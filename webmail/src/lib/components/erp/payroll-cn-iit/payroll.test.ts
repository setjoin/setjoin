import { describe, expect, it, vi } from 'vitest';
import { basic, insured, run, scope, scopeChanges } from './fixtures';
import { validatePayrollRun, type PayrollLine } from './payroll';

function preview(employee: PayrollLine, period = run.period) {
	return validatePayrollRun(scope, { ...run, period, employees: [employee] });
}

function calculate(employee: PayrollLine, period = run.period) {
	const result = preview(employee, period);
	if (result.status !== 'valid') throw new Error(result.status);
	return result.payslips[0];
}

const prior = {
	through: '2026-02', months: 2, grossFen: 4_000_000n, deductionsFen: 400_000n, withheldFen: 78_000n
};

describe('resident wage withholding in fen', () => {
	it.each([
		[3_600_000n, 3n, 10n, 108_000n, 1n],
		[14_400_000n, 10n, 20n, 1_188_000n, 2n],
		[30_000_000n, 20n, 25n, 4_308_000n, 3n],
		[42_000_000n, 25n, 30n, 7_308_000n, 3n],
		[66_000_000n, 30n, 35n, 14_508_000n, 4n],
		[96_000_000n, 35n, 45n, 25_008_000n, 5n]
	])('uses the lower rate through %s fen inclusive', (ceiling, rate, next, tax, increment) => {
		const grossFen = ceiling + 500_000n;
		expect(calculate({ ...basic, grossFen })).toMatchObject({ ratePercent: rate, iitFen: tax });
		expect(calculate({ ...basic, grossFen: grossFen + 1n })).toMatchObject({
			ratePercent: next, iitFen: tax
		});

		// January ended at the ceiling. February adds ten taxable fen at the new rate.
		const january = { through: '2026-01', months: 1, grossFen, deductionsFen: 0n, withheldFen: tax };
		expect(calculate({ ...basic, grossFen: 500_010n, prior: january }, '2026-02')).toMatchObject({
			taxableFen: ceiling + 10n, ratePercent: next, cumulativeIitFen: tax + increment,
			iitFen: increment, netFen: 500_010n - increment
		});
	});

	it('applies the quick deduction once to cumulative income before subtracting prior tax', () => {
		expect(calculate({ ...insured, prior }, '2026-03')).toMatchObject({
			allowanceFen: 1_500_000n, taxableFen: 3_900_000n, ratePercent: 10n,
			quickDeductionFen: 252_000n, cumulativeIitFen: 138_000n,
			previouslyWithheldFen: 78_000n, iitFen: 60_000n, netFen: 1_765_000n
		});
	});

	it('counts eligible months for a new hire and never refunds through monthly withholding', () => {
		expect(calculate(insured, '2026-09').allowanceFen).toBe(500_000n);
		expect(calculate({ ...basic, grossFen: 0n })).toMatchObject({ taxableFen: 0n, iitFen: 0n });
		expect(calculate({ ...basic, prior, otherDeductionsFen: 1_000_000n }, '2026-03'))
			.toMatchObject({ cumulativeIitFen: 48_000n, iitFen: 0n, netFen: 500_000n });
	});

	it('rounds half a fen up and preserves large integers exactly', () => {
		expect(calculate({ ...basic, grossFen: 500_049n }).iitFen).toBe(1n);
		expect(calculate({ ...basic, grossFen: 500_050n }).iitFen).toBe(2n);
		expect(calculate({ ...basic, grossFen: 10_000_000_000_500_001n })).toMatchObject({
			taxableFen: 10_000_000_000_000_001n, iitFen: 4_499_999_981_808_000n,
			netFen: 5_500_000_018_692_001n
		});
	});
});

describe('payroll run validation', () => {
	it('separates employer costs and sums individual payslips without pooling tax brackets', () => {
		const result = validatePayrollRun(scope, run);
		expect(result).toMatchObject({
			status: 'valid',
			totals: {
				grossFen: 2_500_000n, employeeInsuranceFen: 105_000n, employerInsuranceFen: 255_000n,
				employeeHousingFen: 70_000n, employerHousingFen: 70_000n, iitFen: 39_000n, netFen: 2_286_000n
			}
		});
		expect(calculate(insured)).toMatchObject({ taxableFen: 1_300_000n, netFen: 1_786_000n });
	});

	it('rounds each insurance charge independently before summing', () => {
		const small = { baseFen: 50n, employeeBps: 100n, employerBps: 99n };
		expect(calculate({
			...basic, contributions: { ...basic.contributions, pension: small, medical: small }
		})).toMatchObject({ employeeInsuranceFen: 2n, employerInsuranceFen: 0n, netFen: 499_998n });
	});

	it('uses separately capped insurance and housing bases and rounds each housing share in fen', () => {
		// The host has already assessed insurance at 1,000,000 fen and housing at 800,050.
		const housingFund = { baseFen: 800_050n, employeeBps: 700n, employerBps: 1_200n };
		expect(calculate({
			...insured, contributions: { ...insured.contributions, housingFund }
		})).toMatchObject({
			employeeInsuranceFen: 105_000n, employerInsuranceFen: 255_000n,
			employeeHousingFen: 56_004n, employerHousingFen: 96_006n,
			taxableFen: 1_313_996n, iitFen: 39_420n, netFen: 1_799_576n
		});
	});

	it.each(['pension', 'housingFund'] as const)('rejects out-of-range %s rates even on a zero base', scheme => {
		for (const change of [{ employeeBps: 10_001n }, { employerBps: 10_001n }]) {
			const contributions = {
				...basic.contributions, [scheme]: { ...basic.contributions[scheme], ...change }
			};
			expect(preview({ ...basic, contributions })).toStrictEqual({ status: 'invalidContribution', line: 1 });
		}
	});

	it('keeps payroll data out of console output for accepted and rejected batches', () => {
		const levels = ['debug', 'info', 'log', 'warn', 'error', 'trace'] as const;
		const logs = levels.map(level => vi.spyOn(console, level).mockImplementation(() => {}));
		try {
			expect(validatePayrollRun(scope, run).status).toBe('valid');
			expect(validatePayrollRun(scope, { ...run, employees: [basic, { ...insured, grossFen: 1n }] }))
				.toStrictEqual({ status: 'negativeNet', line: 2 });
			expect(validatePayrollRun(null, run)).toStrictEqual({ status: 'unavailable' });
			for (const log of logs) expect(log.mock.calls).toHaveLength(0);
		} finally {
			for (const log of logs) log.mockRestore();
		}
	});

	it('compares declared payroll amounts down to the fen', () => {
		const reported = {
			employeeInsuranceFen: 105_000n, employerInsuranceFen: 255_000n,
			employeeHousingFen: 70_000n, employerHousingFen: 70_000n, iitFen: 39_000n, netFen: 1_786_000n
		};
		expect(preview({ ...insured, reported }).status).toBe('valid');
		expect(preview({ ...insured, reported: { ...reported, iitFen: 39_001n } }))
			.toEqual({ status: 'mismatch', line: 1 });
	});

	it('withholds all results for missing or malformed authorization context', () => {
		const unavailable = { status: 'unavailable' };
		expect(validatePayrollRun(null, run)).toEqual(unavailable);
		expect(validatePayrollRun(scope, null)).toEqual(unavailable);
		for (const change of [
			{ tenantId: '\u200B' }, { companyId: 'company\u0000-a' }, { identityId: 'viewer\u202E-a' },
			{ tenantId: 'tenant\u00AD-a' }, { identityId: 'viewer\u2062-a' },
			{ companyId: 'company\u2063-a' }, { companyId: 'company\u206A-a' },
			{ companyId: '\uFFFA' },
			{ companyId: 'company\uD800-a' }, { identityId: 'viewer\uDC00-a' },
			{ tenantId: 'tenant\u{E0020}-a' },
			{ companyId: ' ' }, { identityId: ' ' }, { tenantId: '\u2800' }, { authGeneration: -1 },
			{ capabilityGeneration: 1.5 }, { capabilityGeneration: Number.MAX_SAFE_INTEGER + 1 }
		]) {
			const malformed = { ...scope, ...change };
			expect(validatePayrollRun(malformed, {
				...run, ...malformed, employees: [{ ...basic, ...malformed }]
			})).toEqual(unavailable);
		}
	});

	it.each(scopeChanges)('rejects a stale run or row before diagnostics after %o', change => {
		const nextScope = { ...scope, ...change };
		const unavailable = { status: 'unavailable' };
		expect(validatePayrollRun(nextScope, {
			...run, period: 'invalid', employees: [{ ...basic, ...nextScope }]
		})).toEqual(unavailable);
		expect(validatePayrollRun(nextScope, {
			...run, ...nextScope, employees: [{ ...basic, ...nextScope, grossFen: -1n }, insured]
		})).toEqual(unavailable);
	});

	it('rejects a foreign company row even when the batch iterator skips it', () => {
		const employees = Object.assign([basic, { ...insured, companyId: 'company-b' }], {
			[Symbol.iterator]: () => [basic].values()
		});
		expect(validatePayrollRun(scope, { ...run, employees })).toStrictEqual({ status: 'unavailable' });
	});

	it('rejects a missing employee even when the array inherits a matching row', () => {
		const employees = [basic];
		employees.length = 2;
		Object.setPrototypeOf(employees, [basic, insured]);
		expect(validatePayrollRun(scope, { ...run, employees })).toStrictEqual({ status: 'unavailable' });
	});

	it('withholds the batch if a row is removed without changing the array length', () => {
		const employees = [basic];
		employees.push({
			...insured,
			get grossFen() {
				Reflect.deleteProperty(employees, 0);
				return insured.grossFen;
			}
		});
		expect(validatePayrollRun(scope, { ...run, employees })).toStrictEqual({ status: 'unavailable' });
	});

	it('rejects a slot reported missing by a proxy even if its own property remains', () => {
		let removed = false;
		const employees = new Proxy([basic, {
			...insured,
			get grossFen() {
				removed = true;
				return insured.grossFen;
			}
		}], {
			has: (target, key) => !(removed && key === '0') && Reflect.has(target, key)
		});
		expect(validatePayrollRun(scope, { ...run, employees })).toStrictEqual({ status: 'unavailable' });
	});

	it('withholds row diagnostics if the run switches to a mixed batch during calculation', () => {
		const batch = { ...run, employees: [basic] };
		batch.employees.push({
			...insured,
			get grossFen() {
				batch.employees = [{ ...basic, companyId: 'company-b' }, insured];
				return -1n;
			}
		});
		expect(validatePayrollRun(scope, batch)).toStrictEqual({ status: 'unavailable' });
	});

	it('checks the run and every row against the same active company', () => {
		const active = { ...scope };
		const batch = {
			...run,
			get employees() {
				active.companyId = 'company-b';
				return [{ ...insured, companyId: 'company-b' }];
			}
		};
		expect(validatePayrollRun(active, batch)).toStrictEqual({ status: 'unavailable' });
	});

	it('withholds row diagnostics if access changes during calculation', () => {
		const active = { ...scope };
		const employee = {
			...basic,
			get grossFen() {
				active.capabilityGeneration++;
				return -1n;
			}
		};
		expect(validatePayrollRun(active, { ...run, employees: [employee] })).toStrictEqual({ status: 'unavailable' });
	});

	it.each([1, 2])('rejects a previously checked row reassigned on read %i of the next slot', read => {
		const first = { ...basic };
		const employees = [first, insured];
		let reads = 0;
		Object.defineProperty(employees, 1, {
			get() {
				if (++reads === read) first.companyId = 'company-b';
				return insured;
			}
		});
		expect(validatePayrollRun(scope, { ...run, employees })).toStrictEqual({ status: 'unavailable' });
	});

	it.each(['removes', 'replaces', 'redefines'])('withholds diagnostics if the final slot read %s an earlier row', change => {
		const employees = [{ ...basic, grossFen: -1n }, insured];
		let reads = 0;
		Object.defineProperty(employees, 1, {
			get() {
				if (++reads === 2) {
					if (change === 'removes') Reflect.deleteProperty(employees, 0);
					else if (change === 'redefines') {
						Object.defineProperty(employees, 0, { get: () => ({ ...basic, companyId: 'company-b' }) });
					} else employees[0] = { ...basic, companyId: 'company-b' };
				}
				return insured;
			}
		});
		expect(validatePayrollRun(scope, { ...run, employees })).toStrictEqual({ status: 'unavailable' });
	});

	it('withholds totals if the final slot read switches the run to a mixed batch', () => {
		const batch = { ...run, employees: [basic, insured] };
		let reads = 0;
		Object.defineProperty(batch.employees, 1, {
			get() {
				if (++reads === 2) batch.employees = [{ ...basic, companyId: 'company-b' }, insured];
				return insured;
			}
		});
		expect(validatePayrollRun(scope, batch)).toStrictEqual({ status: 'unavailable' });
	});

	it('accepts a stable slot getter without invoking it again during the descriptor check', () => {
		const employees = [basic, insured];
		const get = vi.fn(() => basic);
		Object.defineProperty(employees, 0, { get });
		expect(validatePayrollRun(scope, { ...run, employees })).toStrictEqual(validatePayrollRun(scope, run));
		expect(get).toHaveBeenCalledTimes(2);
	});

	it('rejects a batch truncated during the company checks instead of totaling a partial run', () => {
		const employees = [basic, insured];
		Object.defineProperty(employees, 0, {
			get() {
				employees.length = 1;
				return basic;
			}
		});
		expect(validatePayrollRun(scope, { ...run, employees })).toStrictEqual({ status: 'unavailable' });
	});

	it.each([scope.companyId, 'company-b'])('rejects a checked slot replaced by a row from %s', companyId => {
		const employees = [basic];
		let reads = 0;
		Object.defineProperty(employees, 0, {
			get: () => ++reads === 1 ? basic : { ...insured, companyId }
		});
		expect(validatePayrollRun(scope, { ...run, employees })).toStrictEqual({ status: 'unavailable' });
	});

	it('checks history against the period captured from the run header', () => {
		let reads = 0;
		const batch = {
			...run, employees: [{ ...insured, prior }],
			get period() { return ++reads === 1 ? '2026-01' : '2026-03'; }
		};
		expect(validatePayrollRun(scope, batch)).toStrictEqual({ status: 'invalidHistory', line: 1 });
	});

	it('uses the validated gross pay and deductions for withholding', () => {
		let grossReads = 0;
		let deductionReads = 0;
		const employee = {
			...insured,
			get grossFen() { return ++grossReads === 1 ? insured.grossFen : 0n; },
			prior: {
				...prior,
				get deductionsFen() { return ++deductionReads === 1 ? prior.deductionsFen : 0n; }
			}
		};
		expect(preview(employee, '2026-03')).toStrictEqual(preview({ ...insured, prior }, '2026-03'));
	});

	it('rejects malformed run headers, missing IDs and duplicate employees', () => {
		for (const period of ['2018-12', '2026-00', '2026-13', '2026-1', '2026-01-01']) {
			expect(preview(basic, period)).toEqual({ status: 'invalidPeriod' });
		}
		expect(validatePayrollRun(scope, { ...run, currency: 'USD' }))
			.toEqual({ status: 'invalidCurrency' });
		expect(validatePayrollRun(scope, { ...run, employees: [] })).toEqual({ status: 'empty' });
		expect(preview({ ...basic, employeeId: ' ' })).toEqual({ status: 'invalidEmployee', line: 1 });
		expect(validatePayrollRun(scope, { ...run, employees: [basic, basic] }))
			.toEqual({ status: 'duplicate', line: 2 });
	});

	it('rejects blank or control-disguised employee IDs without returning partial payroll', () => {
		for (const employeeId of [
			'\u200B', '\u200D \u200C', '\u2800 \u200B\u2800', 'E-\u200B01', 'E-\uFEFF01', 'E-\n01', 'E-\u202E10',
			'E-\u202801', 'E-\u202901', 'E-\u00AD01', 'E-\u206001', 'E-\u206101',
			'E-\u206201', 'E-\u206301', 'E-\u206401', 'E-\u206501', 'E-\u206A01', 'E-\u206F01',
			'E-\uFFF901', 'E-\uFFFA01', 'E-\uFFFB01',
			'E-\u{E0001}01', 'E-\u{E0020}01', 'E-\u{E007F}01'
		]) {
			expect(validatePayrollRun(scope, { ...run, employees: [basic, { ...insured, employeeId }] }))
				.toStrictEqual({ status: 'invalidEmployee', line: 2 });
		}
		expect(calculate({ ...basic, employeeId: '员工-01' }).employeeId).toBe('员工-01');
		expect(calculate({ ...basic, employeeId: '\u2801\u2800\u2802' }).employeeId).toBe('\u2801\u2800\u2802');
	});

	it('rejects unpaired surrogates in employee IDs while preserving supplementary characters', () => {
		for (const employeeId of ['E-\uD80001', 'E-\uDC0001']) {
			expect(validatePayrollRun(scope, { ...run, employees: [basic, { ...insured, employeeId }] }))
				.toStrictEqual({ status: 'invalidEmployee', line: 2 });
		}
		const employeeId = 'E-\u{20000}01';
		expect(calculate({ ...basic, employeeId }).employeeId).toBe(employeeId);
	});

	it('rejects stale, impossible or negative year-to-date input and requires a January reset', () => {
		for (const change of [
			{ through: '2025-02' }, { through: '2026-01' }, { months: 0 }, { months: 3 },
			{ months: 1.5 }, { deductionsFen: -1n }, { grossFen: -1n }, { withheldFen: 4_000_001n }
		]) {
			expect(preview({ ...basic, prior: { ...prior, ...change } }, '2026-03'))
				.toEqual({ status: 'invalidHistory', line: 1 });
		}
		expect(preview({ ...basic, prior: { ...prior, through: '2025-12' } }).status).toBe('invalidHistory');
	});

	it('rejects non-bigint or negative inputs, invalid shares and negative net pay', () => {
		expect(preview({ ...basic, grossFen: 100 as unknown as bigint }).status).toBe('invalidAmount');
		expect(preview({ ...basic, otherDeductionsFen: -1n }).status).toBe('invalidAmount');
		expect(preview({ ...insured, grossFen: 100n }).status).toBe('negativeNet');
		for (const change of [
			{ baseFen: -1n }, { employeeBps: -1n }, { employerBps: 10_001n }, { employeeBps: 1n }
		]) {
			const contributions = { ...insured.contributions, workInjury: { ...insured.contributions.workInjury, ...change } };
			expect(preview({ ...insured, contributions })).toEqual({ status: 'invalidContribution', line: 1 });
		}
	});
});
