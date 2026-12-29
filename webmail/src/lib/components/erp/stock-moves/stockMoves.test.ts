import { describe, expect, it } from 'vitest';
import {
	availableStock,
	postStockMove,
	validateStockMove,
	type StockLedger,
	type StockMoveDraft
} from './stockMoves';

const empty: StockLedger = { balances: [], moves: [] };
const receipt: StockMoveDraft = {
	kind: 'receipt', reference: 'R1', sku: 'P1', quantity: '8', source: '', destination: 'A'
};
const delivery: StockMoveDraft = {
	...receipt, kind: 'delivery', reference: 'D1', source: 'A', destination: ''
};
const transfer: StockMoveDraft = {
	...delivery, kind: 'transfer', reference: 'T1', quantity: '3', destination: 'B'
};

describe('validateStockMove', () => {
	it.each(['', ' ', '0', '-2', '1.2', '1e2', '0x10', 'NaN', 'Infinity', '9007199254740992'])(
		'rejects invalid whole-unit quantity "%s"',
		(quantity) => {
			expect(validateStockMove(empty, { ...receipt, quantity }).status).toBe('invalidQuantity');
		}
	);

	it.each([
		{ draft: { ...receipt, reference: '  ' }, error: 'missingReference' },
		{ draft: { ...receipt, reference: ' \u200b ' }, error: 'missingReference' },
		{ draft: { ...receipt, sku: ' ' }, error: 'missingSku' },
		{ draft: { ...receipt, sku: '\u2060\u0007' }, error: 'missingSku' },
		{ draft: { ...receipt, kind: 'adjustment' }, error: 'invalidKind' },
		{ draft: { ...receipt, source: 'B' }, error: 'invalidLocations' },
		{ draft: { ...receipt, destination: ' ' }, error: 'invalidLocations' },
		{ draft: { ...receipt, destination: '\u200b' }, error: 'invalidLocations' },
		{ draft: { ...delivery, source: '' }, error: 'invalidLocations' },
		{ draft: { ...delivery, source: '\u200d' }, error: 'invalidLocations' },
		{ draft: { ...delivery, destination: 'B' }, error: 'invalidLocations' },
		{ draft: { ...transfer, source: '' }, error: 'invalidLocations' },
		{ draft: { ...transfer, destination: '' }, error: 'invalidLocations' },
		{ draft: { ...transfer, destination: ' A ' }, error: 'sameLocation' }
	])('rejects $draft as $error', ({ draft, error }) => {
		expect(validateStockMove(empty, draft).status).toBe(error);
		expect(postStockMove(empty, draft, 1).ledger).toBe(empty);
	});
});

describe('postStockMove', () => {
	it('preserves joiners within a nonblank reference on posting and replay', () => {
		const draft = { ...receipt, reference: 'R\u200d1' };
		const posted = postStockMove(empty, draft, 1);
		expect(posted.status).toBe('posted');
		expect(posted.ledger.moves[0].reference).toBe(draft.reference);
		expect(postStockMove(posted.ledger, draft, 2).status).toBe('replayed');
	});

	it('credits receipts, conserves a transfer and permits delivery down to zero', () => {
		const received = postStockMove(empty, receipt, 1).ledger;
		const moved = postStockMove(received, transfer, 2).ledger;
		const sent = postStockMove(moved, { ...delivery, source: 'B', quantity: '3' }, 3).ledger;

		expect(empty.balances).toEqual([]);
		expect(availableStock(received, 'P1', 'A')).toBe(8);
		expect(availableStock(moved, 'P1', 'A')).toBe(5);
		expect(availableStock(moved, 'P1', 'B')).toBe(3);
		expect(availableStock(sent, 'P1', 'A')).toBe(5);
		expect(availableStock(sent, 'P1', 'B')).toBe(0);
		expect(sent.moves.map((row) => row.reference)).toEqual(['D1', 'T1', 'R1']);
		const retry = postStockMove(sent, receipt, 4);
		expect(retry.status).toBe('replayed');
		expect(retry.ledger).toBe(sent);
	});

	it('never borrows from another SKU or location, and a rejection leaves the reference free', () => {
		const ledger = postStockMove(empty, receipt, 1).ledger;
		for (const draft of [
			{ ...delivery, sku: 'P2' },
			{ ...delivery, source: 'B' },
			{ ...delivery, quantity: '9' },
			{ ...transfer, quantity: '9' }
		]) {
			const result = postStockMove(ledger, draft, 2);
			expect(result.status).toBe('insufficientStock');
			expect(result.ledger).toBe(ledger);
		}
		expect(postStockMove(ledger, delivery, 3).status).toBe('posted');
	});

	it.each([receipt, delivery, transfer])('replays $kind even if availability changed', (draft) => {
		const start = draft.kind === 'receipt' ? empty : postStockMove(empty, receipt, 1).ledger;
		const posted = postStockMove(start, draft, 2);
		expect(posted.status).toBe('posted');
		const retry = postStockMove(posted.ledger, {
			...draft, reference: ' ' + draft.reference, sku: 'P1 ', quantity: '0' + draft.quantity
		}, 3);
		expect(retry.status).toBe('replayed');
		expect(retry.ledger).toBe(posted.ledger);
		expect(retry.ledger.moves[0].postedAt).toBe(2);
	});

	it('rejects reuse of a posted reference for a different payload', () => {
		const received = postStockMove(empty, receipt, 1).ledger;
		const ledger = postStockMove(received, transfer, 2).ledger;
		for (const change of [
			{ quantity: '1' }, { sku: 'P2' }, { source: 'C' }, { destination: 'C' },
			{ kind: 'delivery', destination: '' }
		]) {
			const result = postStockMove(ledger, { ...transfer, ...change }, 3);
			expect(result.status).toBe('referenceConflict');
			expect(result.ledger).toBe(ledger);
		}
	});

	it('does not debit the source when crediting the destination would overflow', () => {
		const received = postStockMove(empty, receipt, 1).ledger;
		const full = postStockMove(received, {
			...receipt, reference: 'R2', destination: 'B', quantity: String(Number.MAX_SAFE_INTEGER)
		}, 2).ledger;
		const result = postStockMove(full, transfer, 3);
		expect(result.status).toBe('stockOverflow');
		expect(result.ledger).toBe(full);
		expect(availableStock(full, 'P1', 'A')).toBe(8);
	});
});
