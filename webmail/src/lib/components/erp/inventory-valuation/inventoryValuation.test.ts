import { describe, expect, it } from 'vitest';
import {
	checkPostingBalance,
	validateInventoryValuation,
	type JournalEntry,
	type Movement,
	type ValuationInput
} from './inventoryValuation';

const date = '2024-02-29';

function receipt(quantity: string, unitCostMinor: string): Movement {
	return { date, kind: 'receipt', quantity, unitCostMinor };
}

function issue(quantity: string): Movement {
	return { date, kind: 'issue', quantity };
}

function calculate(method: ValuationInput['method'], movements: Movement[], standardCostMinor?: string) {
	const result = validateInventoryValuation({ method, movements, standardCostMinor });
	if (!result.ok) throw new Error(result.error);
	expect(result.balance.balanced).toBe(true);
	expect(result.balance.debitMinor).toBe(result.balance.creditMinor);
	expect(result.balance.inventoryMinor).toBe(result.valueMinor);
	expect(result.entries).toHaveLength(movements.length);
	return result;
}

describe('perpetual inventory valuation', () => {
	it('uses FIFO layers in entry order, including partial and same-day receipts', () => {
		const moves = [
			receipt('3', '100'), receipt('4', '150'), issue('2'),
			receipt('1', '230'), issue('3')
		];
		const original = structuredClone(moves);
		const result = calculate('fifo', moves);
		expect(result).toMatchObject({ quantity: 3n, valueMinor: 530n, cogsMinor: 600n });
		expect(result.entries[4].lines).toEqual([
			{ account: 'cogs', side: 'debit', amountMinor: 400n },
			{ account: 'inventory', side: 'credit', amountMinor: 400n }
		]);
		expect(moves).toEqual(original);
		expect(calculate('fifo', moves)).toEqual(result);
	});

	it('recomputes AVCO from remaining stock after a new receipt', () => {
		const result = calculate('avco', [
			receipt('2', '100'), receipt('2', '200'), issue('3'), receipt('1', '300'), issue('1')
		]);
		expect(result).toMatchObject({ quantity: 1n, valueMinor: 225n, cogsMinor: 675n });
		expect(result.entries[2].lines[0].amountMinor).toBe(450n);
	});

	it('rounds the extended cost half up and clears the rounding residual on depletion', () => {
		const result = calculate('avco', [
			receipt('2', '1'), receipt('2', '2'), issue('2'), issue('1'), issue('1')
		]);
		expect(result.entries.slice(2).map((entry) => entry.lines[0].amountMinor)).toEqual([3n, 2n, 1n]);
		expect(result).toMatchObject({ quantity: 0n, valueMinor: 0n, cogsMinor: 6n });
	});

	it('books both signs of purchase price variance and issues at standard cost', () => {
		const result = calculate('standard', [
			receipt('2', '110'), receipt('1', '70'), receipt('1', '100'), issue('3')
		], '100');
		expect(result.entries[0].lines).toEqual([
			{ account: 'inventory', side: 'debit', amountMinor: 200n },
			{ account: 'receiptsClearing', side: 'credit', amountMinor: 220n },
			{ account: 'priceVariance', side: 'debit', amountMinor: 20n }
		]);
		expect(result.entries[1].lines[2]).toEqual({
			account: 'priceVariance', side: 'credit', amountMinor: 30n
		});
		expect(result.entries[2].lines).toHaveLength(2);
		expect(result).toMatchObject({
			quantity: 1n, valueMinor: 100n, cogsMinor: 300n,
			balance: { debitMinor: 720n, creditMinor: 720n }
		});
	});

	it.each(['fifo', 'avco', 'standard'] as const)('preserves exact large %s quantities and prices', (method) => {
		const large = 9007199254740993n;
		const result = calculate(method, [
			receipt(String(large), String(large)), issue(String(large - 1n))
		], String(large));
		expect(result.quantity).toBe(1n);
		expect(result.valueMinor).toBe(large);
		expect(result.cogsMinor).toBe(large * (large - 1n));
	});

	it('allows zero-cost inventory and starts fresh after depletion', () => {
		const result = calculate('fifo', [receipt('3', '0'), issue('3'), receipt('1', '9')]);
		expect(result).toMatchObject({ quantity: 1n, valueMinor: 9n, cogsMinor: 0n });
	});
});

describe('input validation', () => {
	it.each([null, undefined])('rejects a missing valuation (%s) without throwing', (input) => {
		expect(validateInventoryValuation(input as unknown as ValuationInput))
			.toEqual({ ok: false, error: 'invalidMethod' });
	});

	it.each(['', ' ', ' 10', '1e2', '1.5', '-1', '+2', '0x20', '1,000', '9'.repeat(41)])(
		'rejects malformed quantities and costs (%j)', (value) => {
			expect(validateInventoryValuation({ method: 'fifo', movements: [receipt(value, '1')] }))
				.toEqual({ ok: false, error: 'invalidQuantity', index: 0 });
			expect(validateInventoryValuation({ method: 'avco', movements: [receipt('1', value)] }))
				.toEqual({ ok: false, error: 'invalidCost', index: 0 });
			expect(validateInventoryValuation({
				method: 'standard', standardCostMinor: value, movements: [receipt('1', '1')]
			})).toEqual({ ok: false, error: 'invalidStandard' });
		}
	);

	it('requires movements, positive quantities and the relevant costs', () => {
		const malformed = { length: 1 } as unknown as Movement[];
		expect(validateInventoryValuation({ method: 'fifo', movements: malformed }))
			.toEqual({ ok: false, error: 'empty' });
		expect(validateInventoryValuation({ method: 'fifo', movements: [] }))
			.toEqual({ ok: false, error: 'empty' });
		expect(validateInventoryValuation({ method: 'fifo', movements: [receipt('0', '2')] }))
			.toEqual({ ok: false, error: 'invalidQuantity', index: 0 });
		expect(validateInventoryValuation({ method: 'standard', movements: [receipt('1', '1')] }))
			.toEqual({ ok: false, error: 'invalidStandard' });
		expect(validateInventoryValuation({ method: 'fifo', movements: [{ date, kind: 'receipt', quantity: '2' }] }))
			.toEqual({ ok: false, error: 'invalidCost', index: 0 });
		expect(calculate('avco', [receipt('1', '1')], 'invalid').valueMinor).toBe(1n);
	});

	it('rejects a missing movement at its original index without returning a partial valuation', () => {
		const movements = [receipt('2', '5')];
		movements[2] = issue('1');
		expect(validateInventoryValuation({ method: 'fifo', movements }))
			.toEqual({ ok: false, error: 'invalidKind', index: 1 });
	});

	it('rejects a non-string date even when it coerces to a calendar date', () => {
		const move = { ...receipt('1', '5'), date: [date] } as unknown as Movement;
		expect(validateInventoryValuation({ method: 'fifo', movements: [move] }))
			.toEqual({ ok: false, error: 'invalidDate', index: 0 });
	});

	it('rejects invalid dates and prevents a future receipt from covering a shortfall', () => {
		const first = receipt('1', '5');
		for (const invalid of ['', '2023-02-29', '2024-04-31', '2024-1-1', '2024-02-29T10:00Z']) {
			expect(validateInventoryValuation({ method: 'fifo', movements: [{ ...first, date: invalid }] }))
				.toEqual({ ok: false, error: 'invalidDate', index: 0 });
		}
		expect(validateInventoryValuation({
			method: 'fifo', movements: [first, { ...issue('1'), date: '2024-02-28' }]
		})).toEqual({ ok: false, error: 'outOfOrder', index: 1 });
		expect(validateInventoryValuation({ method: 'fifo', movements: [first, issue('2'), first] }))
			.toEqual({ ok: false, error: 'insufficientStock', index: 1 });
	});
});

describe('perpetual journal check', () => {
	function entry(debit: bigint, credit: bigint): JournalEntry {
		return {
			kind: 'receipt', date,
			lines: [
				{ account: 'inventory', side: 'debit', amountMinor: debit },
				{ account: 'receiptsClearing', side: 'credit', amountMinor: credit }
			]
		};
	}

	it('rejects offsetting imbalances despite equal grand totals', () => {
		expect(checkPostingBalance([entry(99n, 100n), entry(101n, 100n)])).toMatchObject({
			balanced: false, debitMinor: 200n, creditMinor: 200n
		});
	});

	it('discards all totals when negative postings reduce an earlier receipt', () => {
		expect(checkPostingBalance([entry(10n, 10n), entry(-3n, -3n)])).toEqual({
			balanced: false, debitMinor: 0n, creditMinor: 0n, inventoryMinor: 0n
		});
	});

	it('rejects doubled postings even when the matching issue leaves closing inventory unchanged', () => {
		const { entries } = calculate('fifo', [receipt('1', '5'), issue('1')]);
		const doubled = entries.map((move) => ({ ...move, lines: [...move.lines, ...move.lines] }));
		expect(checkPostingBalance(doubled)).toEqual({
			balanced: false, debitMinor: 0n, creditMinor: 0n, inventoryMinor: 0n
		});
		expect(checkPostingBalance([...entries, ...entries])).toEqual({
			balanced: true, debitMinor: 20n, creditMinor: 20n, inventoryMinor: 0n
		});
	});

	it.each([0, 1, 2])('rejects a repeated standard receipt posting at index %i despite equal totals', (index) => {
		const { entries } = calculate('standard', [receipt('1', '120')], '100');
		const lines = [...entries[0].lines];
		const half = { ...lines[index], amountMinor: lines[index].amountMinor / 2n };
		lines.splice(index, 1, half, { ...half });
		expect(checkPostingBalance([{ ...entries[0], lines }])).toEqual({
			balanced: false, debitMinor: 0n, creditMinor: 0n, inventoryMinor: 0n
		});
	});

	it.each(['2024-02-28', '2024-02-30'])('rejects a backdated or impossible issue date %s without partial totals', (issueDate) => {
		const { entries } = calculate('fifo', [receipt('1', '5'), issue('1')]);
		expect(checkPostingBalance([entries[0], { ...entries[1], date: issueDate }])).toEqual({
			balanced: false, debitMinor: 0n, creditMinor: 0n, inventoryMinor: 0n
		});
	});

	it('rejects a zero-cost issue before the first same-day receipt', () => {
		const { entries } = calculate('fifo', [receipt('1', '0'), issue('1')]);
		expect(checkPostingBalance([entries[1], entries[0]]).balanced).toBe(false);
	});

	it('rejects a negative inventory value even when a later same-day receipt covers it', () => {
		const { entries, balance } = calculate('fifo', [
			receipt('1', '4'), issue('1'), receipt('1', '5'), issue('1')
		]);
		const [firstReceipt, firstIssue, secondReceipt, secondIssue] = entries;
		expect(checkPostingBalance([firstReceipt, secondIssue, secondReceipt, firstIssue]))
			.toEqual({ ...balance, balanced: false });
	});

	it.each(['debit', 'credit'] as const)('rejects a zero price variance on the %s side of a matching receipt', (side) => {
		const malformed = entry(100n, 100n);
		malformed.lines = [...malformed.lines, { account: 'priceVariance', side, amountMinor: 0n }];
		expect(checkPostingBalance([entry(2n, 2n), malformed])).toEqual({
			balanced: false, debitMinor: 0n, creditMinor: 0n, inventoryMinor: 0n
		});
	});

	it('rejects offsetting price variances that inflate both totals on one receipt', () => {
		const malformed = entry(100n, 100n);
		malformed.lines = [
			...malformed.lines,
			{ account: 'priceVariance', side: 'debit', amountMinor: 10n },
			{ account: 'priceVariance', side: 'credit', amountMinor: 10n }
		];
		expect(checkPostingBalance([entry(2n, 2n), malformed])).toEqual({
			balanced: false, debitMinor: 0n, creditMinor: 0n, inventoryMinor: 0n
		});
	});

	it('rejects a receipt that credits inventory back to itself', () => {
		const malformed = entry(5n, 5n);
		malformed.lines[1].account = 'inventory';
		expect(checkPostingBalance([entry(2n, 2n), malformed])).toEqual({
			balanced: false, debitMinor: 0n, creditMinor: 0n, inventoryMinor: 0n
		});
	});

	it('requires the accounts for the declared movement even when amounts balance', () => {
		const malformed = entry(5n, 5n);
		expect(checkPostingBalance([{ ...malformed, kind: 'issue' }]).balanced).toBe(false);
		malformed.lines[0].account = 'priceVariance';
		expect(checkPostingBalance([malformed]).balanced).toBe(false);
	});

	it('does not treat an unknown movement kind as an issue', () => {
		const { entries } = calculate('fifo', [receipt('1', '5'), issue('1')]);
		Object.assign(entries[1], { kind: 'other' });
		expect(checkPostingBalance(entries).balanced).toBe(false);
	});

	it('does not count an unknown side as credit or return partial totals', () => {
		const malformed = entry(5n, 5n);
		Object.assign(malformed.lines[1], { side: 'other' });
		expect(checkPostingBalance([entry(2n, 2n), malformed])).toEqual({
			balanced: false, debitMinor: 0n, creditMinor: 0n, inventoryMinor: 0n
		});
	});

	it('rejects an unknown account instead of reporting balanced totals with a missing inventory debit', () => {
		const malformed = entry(5n, 5n);
		Object.assign(malformed.lines[0], { account: 'other' });
		expect(checkPostingBalance([entry(2n, 2n), malformed])).toEqual({
			balanced: false, debitMinor: 0n, creditMinor: 0n, inventoryMinor: 0n
		});
	});

	it('rejects matching string amounts before they can concatenate into equal totals', () => {
		const malformed = entry(5n, 5n);
		for (const line of malformed.lines) Object.assign(line, { amountMinor: '5' });
		expect(checkPostingBalance([malformed])).toEqual({
			balanced: false, debitMinor: 0n, creditMinor: 0n, inventoryMinor: 0n
		});
	});

	it('rejects sparse journals and missing posting lines', () => {
		const entries: JournalEntry[] = [];
		entries[1] = entry(1n, 1n);
		expect(checkPostingBalance(entries).balanced).toBe(false);
		const lines = [...entries[1].lines];
		lines.length++;
		expect(checkPostingBalance([{ ...entries[1], lines }]).balanced).toBe(false);
	});

	it.each([0, 1])('discards all totals when required posting %i is removed', (index) => {
		const { entries } = calculate('standard', [receipt('2', '120'), issue('1')], '100');
		for (const movement of entries) {
			const lines = movement.lines.filter((_, i) => i !== index);
			expect(checkPostingBalance([entries[0], { ...movement, lines }])).toEqual({
				balanced: false, debitMinor: 0n, creditMinor: 0n, inventoryMinor: 0n
			});
		}
	});

	it('rejects empty, one-sided and negative postings', () => {
		const malformed = { length: 1 } as unknown as JournalEntry[];
		expect(checkPostingBalance(malformed).balanced).toBe(false);
		expect(checkPostingBalance([]).balanced).toBe(false);
		expect(checkPostingBalance([{ ...entry(0n, 0n), lines: [] }]).balanced).toBe(false);
		expect(checkPostingBalance([{ ...entry(0n, 0n), lines: [entry(0n, 0n).lines[0]] }]).balanced).toBe(false);
		expect(checkPostingBalance([entry(-5n, -5n)]).balanced).toBe(false);
	});
});
