import { describe, expect, it } from 'vitest';
import { caps, checkCalculation, checkLimits, checkSpill, checkTable, previewSolver } from './calc';
import { copy } from './copy';

describe('C03 calculation modes', () => {
	it.each(['auto', 'autoNoTable', 'manual'])('preserves %s independently of iteration', (mode) => {
		expect(checkCalculation(mode, '100', '0.001', false)).toStrictEqual({
			mode, countValid: true, toleranceValid: true, example: null
		});
		expect(checkCalculation(mode, '100', '0,001', true).example).toStrictEqual({
			converged: true, step: 10
		});
	});

	it('distinguishes the last allowed step from a failure to converge', () => {
		expect(checkCalculation('manual', '1', '1', true).example).toStrictEqual({ converged: true, step: 1 });
		expect(checkCalculation('auto', '9', '0.001', true).example).toStrictEqual({ converged: false, step: 9 });
		expect(checkCalculation('auto', '10', '0.001', true).example).toStrictEqual({ converged: true, step: 10 });
		expect(checkCalculation('auto', '10000', '1e-12', true).example).toStrictEqual({ converged: true, step: 40 });
		expect(checkCalculation('other', '100', '0.1', true)).toStrictEqual({
			mode: undefined, countValid: true, toleranceValid: true, example: null
		});
	});

	it.each(['', '0', '-1', '1.5', '10001', '1e2', 'Infinity', '0x10', '2 steps'])(
		'refuses the iteration count "%s"', (raw) => {
			const result = checkCalculation('auto', raw, '0.1', true);
			expect(result.countValid).toBe(false);
			expect(result.example).toBeNull();
		}
	);

	it.each([' ', '0', '-1', '1e-13', '1.001', 'NaN', 'Infinity', '1e500', '0.1x'])(
		'refuses the tolerance "%s"', (raw) => {
			const result = checkCalculation('auto', '1', raw, true);
			expect(result.toleranceValid).toBe(false);
			expect(result.example).toBeNull();
		}
	);
});

describe('C04 dynamic array spill', () => {
	const input = { anchor: '$z$2', rows: '3', columns: '2', occupied: '', reserved: '' };

	it('normalizes absolute references, crosses Z and excludes adjacent cells and its own formula', () => {
		expect(checkSpill({ ...input, occupied: 'Z2, Y2:Y4, ab3, AA5', reserved: 'Z1:AA1' }))
			.toStrictEqual({ status: 'clear', range: 'Z2:AA4' });
	});

	it('reports the first obstruction in row order regardless of input order', () => {
		expect(checkSpill({ ...input, occupied: 'AA4, Z3，$aa$2' }))
			.toStrictEqual({ status: 'blocked', range: 'Z2:AA4', cell: 'AA2' });
		expect(checkSpill({ ...input, occupied: 'Z2:Z4' }))
			.toStrictEqual({ status: 'blocked', range: 'Z2:AA4', cell: 'Z3' });
		expect(checkSpill({ ...input, occupied: 'A1:XFD1048576' }))
			.toStrictEqual({ status: 'blocked', range: 'Z2:AA4', cell: 'AA2' });
	});

	it('counts a merged cell or a different array covering the anchor as a collision', () => {
		expect(checkSpill({ ...input, reserved: 'X1:Z2', occupied: 'AA4' }))
			.toStrictEqual({ status: 'blocked', range: 'Z2:AA4', cell: 'Z2' });
		expect(checkSpill({ ...input, reserved: 'AA4:AB5' }))
			.toStrictEqual({ status: 'blocked', range: 'Z2:AA4', cell: 'AA4' });
	});

	it('checks both worksheet edges and the spill budget inclusively', () => {
		const corner = { ...input, anchor: 'XFD1048576', rows: '1', columns: '1' };
		expect(checkSpill(corner)).toStrictEqual({ status: 'clear', range: 'XFD1048576' });
		expect(checkSpill({ ...corner, columns: '2' })).toStrictEqual({ status: 'offSheet' });
		expect(checkSpill({ ...corner, rows: '2' })).toStrictEqual({ status: 'offSheet' });
		expect(checkSpill({ ...input, rows: '32768' })).toStrictEqual({ status: 'clear', range: 'Z2:AA32769' });
		expect(checkSpill({ ...input, rows: '32769' })).toStrictEqual({ status: 'spillCap' });
	});

	it.each(['A0', 'XFE1', 'A1048577', '1B', 'Sheet!A1', 'A1:B2'])('rejects anchor %s', (anchor) => {
		expect(checkSpill({ ...input, anchor })).toStrictEqual({ status: 'badAnchor' });
	});

	it.each(['', '0', '-2', '1.5', '9007199254740993'])('rejects size "%s"', (rows) => {
		expect(checkSpill({ ...input, rows })).toStrictEqual({ status: 'badSize' });
	});

	it.each(['A1,', 'B2:A1', 'C3::D4', 'A1,,A2', 'A1,'.repeat(700) + 'B1'])(
		'rejects malformed or excessive range lists even after a collision', (reserved) => {
			expect(checkSpill({ ...input, occupied: 'AA3', reserved })).toStrictEqual({ status: 'badRanges' });
		}
	);
});

describe('C05 structured table and validation rules', () => {
	const input = {
		name: 'Orders', range: 'B2:C20', headers: 'Units, Price',
		kind: 'whole', min: '1', max: '10', choices: ''
	};
	const valid = { status: 'validRule', reference: 'Orders[Units]' };

	it('binds only the active rule to the first data column', () => {
		expect(checkTable({ ...input, max: '1' })).toStrictEqual(valid);
		expect(checkTable({ ...input, kind: 'decimal', min: '-0,25', max: '0.1' })).toStrictEqual(valid);
		expect(checkTable({ ...input, kind: 'list', min: '', choices: 'A, B' })).toStrictEqual(valid);
		expect(checkTable({ ...input, name: '订单', headers: '数量，单价' }))
			.toStrictEqual({ status: 'validRule', reference: '订单[数量]' });
	});

	it('keeps names beyond the last R1C1 row available', () => {
		expect(checkTable({ ...input, name: 'R1048577C' })).toStrictEqual({ status: 'validRule', reference: 'R1048577C[Units]' });
	});

	it.each(['', 'A1', 'TRUE', 'R1C1', 'RC', 'r1c', 'R1048576C', 'Two words', 'a'.repeat(256)])('rejects table name "%s"', (name) => {
		expect(checkTable({ ...input, name })).toStrictEqual({ status: 'badName' });
	});

	it.each(['', 'A1', 'B2:C2', 'D5:C2', 'A1:XFE4'])('rejects table area "%s"', (range) => {
		expect(checkTable({ ...input, range })).toStrictEqual({ status: 'badTableRange' });
	});

	it.each(['Units', 'Units, ', 'A,B,C', 'Units, UNITS', 'A[B],C'])('rejects headers "%s"', (headers) => {
		expect(checkTable({ ...input, headers })).toStrictEqual({ status: 'badHeaders' });
	});

	it.each(['', 'a,', 'a,,b', 'A, a', 'a, ,b'])('rejects list "%s"', (choices) => {
		expect(checkTable({ ...input, kind: 'list', choices })).toStrictEqual({ status: 'badList' });
	});

	it('rejects unknown rules, reversed bounds and invalid numbers', () => {
		expect(checkTable({ ...input, kind: 'unknown' })).toStrictEqual({ status: 'badRule' });
		for (const min of ['', '1.2', '11', '1e2']) {
			expect(checkTable({ ...input, min })).toStrictEqual({ status: 'badBounds' });
		}
		for (const max of ['NaN', '1e999', '0.9', '1.2.3', '']) {
			expect(checkTable({ ...input, kind: 'decimal', max })).toStrictEqual({ status: 'badBounds' });
		}
	});
});

describe('C09 worksheet and workbook budgets', () => {
	const exact = { rows: '1048576', columns: '16384', cells: '1000000', memoryMiB: '256', work: '64000000' };

	it('warns at each inclusive cap and preserves simultaneous violations', () => {
		expect(checkLimits(exact)).toStrictEqual(Object.entries(caps).map(([metric, cap]) => ({
			metric, cap, status: 'atCap'
		})));
		const limits = checkLimits({ rows: '1048577', columns: '16385', cells: '1000001', memoryMiB: '257', work: '64000001' });
		expect(limits.map((item) => item.status)).toStrictEqual(Array(5).fill('overCap'));
	});

	it('accepts a sparse grid and rejects fractional, missing, negative or unsafe totals', () => {
		expect(checkLimits({ ...exact, cells: '0', memoryMiB: '0', work: '0' }).map((item) => item.status))
			.toStrictEqual(['atCap', 'atCap', 'withinCap', 'withinCap', 'withinCap']);
		const limits = checkLimits({ rows: '0', columns: '-1', cells: '1.5', memoryMiB: '', work: '9007199254740992' });
		expect(limits.map((item) => item.status)).toStrictEqual(Array(5).fill('invalidMetric'));
	});
});

describe('C13 whole-unit target feasibility', () => {
	const goal = { lower: '0', upper: '30', rate: '5', base: '20', target: '100' };

	it('verifies exact solutions including both endpoints and negative rates', () => {
		expect(previewSolver({ ...goal, lower: '16', upper: '16' }))
			.toStrictEqual({ status: 'feasible', units: 16, value: 100 });
		expect(previewSolver({ ...goal, rate: '-4', target: '-100' }))
			.toStrictEqual({ status: 'feasible', units: 30, value: -100 });
		expect(previewSolver({ ...goal, rate: '0', target: '20' }))
			.toStrictEqual({ status: 'feasible', units: 0, value: 20 });
	});

	it('separates provably infeasible cases from unverified ones', () => {
		for (const change of [{ lower: '17' }, { upper: '15' }, { target: '99' }, { rate: '0' }]) {
			expect(previewSolver({ ...goal, ...change })).toStrictEqual({ status: 'infeasible' });
		}
		for (const change of [
			{ lower: '31' }, { target: '' }, { base: ' ' }, { rate: '0x5' }, { upper: 'Infinity' },
			{ lower: 'NaN' }, { rate: '0.5' }, { target: '9007199254740992' },
			{ target: '9007199254740991', base: '-1' }
		]) {
			expect(previewSolver({ ...goal, ...change })).toStrictEqual({ status: 'unknown' });
		}
	});
});

describe('local copy', () => {
	it('provides every label in each locale and addresses the reader formally', () => {
		for (const messages of Object.values(copy)) {
			expect(Object.keys(messages).sort()).toStrictEqual(Object.keys(copy.en).sort());
			expect(Object.values(messages).every((label) => label.trim().length > 0)).toBe(true);
		}
		expect(copy.zh.intro).toContain('您');
		expect(copy.de.intro).toContain('Sie');
	});
});
