import { SvelteSet } from 'svelte/reactivity';

// ARCH-049: the host supplies an already authorized CompanyTx snapshot or null.
// Capture the scope at fetch time. Never relabel retained data with the live scope.
// Matching scope here only rejects stale/mixed previews. It cannot authorize a payroll run.
export interface CompanyScope {
	readonly tenantId: string;
	readonly companyId: string;
	readonly identityId: string;
	/** Advances on reauthentication, even for the same identity. */
	readonly authGeneration: number;
	/** Advances whenever effective payroll access changes, including restoration. */
	readonly capabilityGeneration: number;
}

// Locally assessed bases (after applicable floors/caps) and rates in basis points.
// Only tax-deductible personal contributions are in scope for this preview.
interface Contribution {
	readonly baseFen: bigint;
	readonly employeeBps: bigint;
	readonly employerBps: bigint;
}

const schemes = ['pension', 'medical', 'unemployment', 'workInjury', 'maternity', 'housingFund'] as const;
type Contributions = Readonly<Record<(typeof schemes)[number], Contribution>>;

export interface PayrollLine extends CompanyScope {
	readonly employeeId: string;
	readonly grossFen: bigint;
	readonly contributions: Contributions;
	/** This month's eligible deductions other than contributions and the basic allowance. */
	readonly otherDeductionsFen: bigint;
	/** Null at the first eligible month of this tax year with this employer. */
	readonly prior: {
		readonly through: string;
		readonly months: number;
		readonly grossFen: bigint;
		/** Includes prior personal contributions and other deductions, excludes the basic allowance. */
		readonly deductionsFen: bigint;
		readonly withheldFen: bigint;
	} | null;
	readonly reported?: Deductions;
}

export interface PayrollRun extends CompanyScope {
	readonly period: string;
	readonly currency: string;
	readonly employees: readonly PayrollLine[];
}

interface Deductions {
	readonly employeeInsuranceFen: bigint;
	readonly employerInsuranceFen: bigint;
	readonly employeeHousingFen: bigint;
	readonly employerHousingFen: bigint;
	readonly iitFen: bigint;
	readonly netFen: bigint;
}

interface Totals extends Deductions {
	readonly grossFen: bigint;
}

interface Payslip extends Totals {
	readonly employeeId: string;
	readonly allowanceFen: bigint;
	readonly taxableFen: bigint;
	readonly ratePercent: bigint;
	readonly quickDeductionFen: bigint;
	readonly cumulativeIitFen: bigint;
	readonly previouslyWithheldFen: bigint;
}

export type PayrollPreview =
	| { status: 'unavailable' | 'invalidPeriod' | 'invalidCurrency' | 'empty' }
	| { status: 'invalidEmployee' | 'duplicate' | 'invalidAmount' | 'invalidHistory'
		| 'invalidContribution' | 'negativeNet' | 'mismatch'; line: number }
	| { status: 'valid'; period: string; totals: Totals; payslips: readonly Payslip[] };

// Resident wages, ordinary cumulative method. State Taxation Administration
// Announcement 2018 No. 61, art. 6 and withholding rate table 1.
// Inclusive ceiling (fen), percent, quick deduction (fen).
const brackets = [
	[3_600_000n, 3n, 0n],
	[14_400_000n, 10n, 252_000n],
	[30_000_000n, 20n, 1_692_000n],
	[42_000_000n, 25n, 3_192_000n],
	[66_000_000n, 30n, 5_292_000n],
	[96_000_000n, 35n, 8_592_000n]
] as const;
const topBracket = [null, 45n, 18_192_000n] as const;

function validId(value: string): boolean {
	// Reject blank labels and hidden separators without rewriting opaque IDs.
	return typeof value === 'string' && value.trim() === value &&
		/[^\s\p{Default_Ignorable_Code_Point}\u2800]/u.test(value) &&
		!/[\p{Cc}\p{Cs}\p{Bidi_Control}\u00AD\u200B\u2028\u2029\u2060-\u206F\uFEFF\uFFF9-\uFFFB\u{E0000}-\u{E007F}]/u.test(value);
}

function validGeneration(value: number): boolean {
	return Number.isSafeInteger(value) && value >= 0;
}

function matches(scope: CompanyScope, item: CompanyScope): boolean {
	return item?.tenantId === scope.tenantId && item.companyId === scope.companyId &&
		item.identityId === scope.identityId && item.authGeneration === scope.authGeneration &&
		item.capabilityGeneration === scope.capabilityGeneration;
}

function nonnegative(value: bigint): boolean {
	return typeof value === 'bigint' && value >= 0n;
}

function checkedHistory(prior: PayrollLine['prior'], period: string): PayrollLine['prior'] | undefined {
	if (prior === null) return null;
	if (!prior) return undefined;
	const { through, months, grossFen, deductionsFen, withheldFen } = prior;
	const month = Number(period.slice(5));
	if (!Number.isInteger(months) || months < 1 || months >= month ||
		through !== period.slice(0, 5) + String(month - 1).padStart(2, '0') ||
		!nonnegative(grossFen) || !nonnegative(deductionsFen) ||
		!nonnegative(withheldFen) || withheldFen > grossFen) return undefined;
	return { through, months, grossFen, deductionsFen, withheldFen };
}

// Round each nonnegative charge half up to one fen, before adding charges.
function charge(base: bigint, bps: bigint): bigint {
	return (base * bps + 5_000n) / 10_000n;
}

function contributions(input: Contributions) {
	let employeeInsuranceFen = 0n;
	let employerInsuranceFen = 0n;
	let employeeHousingFen = 0n;
	let employerHousingFen = 0n;
	for (const scheme of schemes) {
		const entry = input?.[scheme];
		if (!entry) return null;
		const { baseFen, employeeBps, employerBps } = entry;
		if (!nonnegative(baseFen) || !nonnegative(employeeBps) || employeeBps > 10_000n ||
			!nonnegative(employerBps) || employerBps > 10_000n) return null;
		// PRC Social Insurance Law, arts. 33 and 53: employer only.
		if ((scheme === 'workInjury' || scheme === 'maternity') && employeeBps !== 0n) return null;
		if (scheme === 'housingFund') {
			employeeHousingFen = charge(baseFen, employeeBps);
			employerHousingFen = charge(baseFen, employerBps);
		} else {
			employeeInsuranceFen += charge(baseFen, employeeBps);
			employerInsuranceFen += charge(baseFen, employerBps);
		}
	}
	return { employeeInsuranceFen, employerInsuranceFen, employeeHousingFen, employerHousingFen };
}

function positivePart(amount: bigint): bigint {
	return amount > 0n ? amount : 0n;
}

function withholding(grossFen: bigint, prior: PayrollLine['prior'], otherDeductionsFen: bigint, personalFen: bigint) {
	const allowanceFen = BigInt((prior?.months ?? 0) + 1) * 500_000n;
	const taxableFen = positivePart((prior?.grossFen ?? 0n) + grossFen - allowanceFen -
		(prior?.deductionsFen ?? 0n) - personalFen - otherDeductionsFen);
	const [, ratePercent, quickDeductionFen] = brackets.find(([ceiling]) => taxableFen <= ceiling) ?? topBracket;
	const cumulativeIitFen = charge(taxableFen, ratePercent * 100n) - quickDeductionFen;
	const previouslyWithheldFen = prior?.withheldFen ?? 0n;
	// A negative difference carries forward. Never issue a refund in a monthly run.
	const iitFen = positivePart(cumulativeIitFen - previouslyWithheldFen);
	return { allowanceFen, taxableFen, ratePercent, quickDeductionFen, cumulativeIitFen,
		previouslyWithheldFen, iitFen };
}

const deductionKeys = [
	'employeeInsuranceFen', 'employerInsuranceFen', 'employeeHousingFen', 'employerHousingFen',
	'iitFen', 'netFen'
] as const;

export function validatePayrollRun(scope: CompanyScope | null, run: PayrollRun | null): PayrollPreview {
	if (!scope || !run) return { status: 'unavailable' };
	const { tenantId, companyId, identityId, authGeneration, capabilityGeneration } = scope;
	const active = { tenantId, companyId, identityId, authGeneration, capabilityGeneration };
	if (!validId(tenantId) || !validId(companyId) || !validId(identityId) ||
		!validGeneration(authGeneration) || !validGeneration(capabilityGeneration) ||
		!matches(active, run)) return { status: 'unavailable' };
	let rows = run.employees;
	if (!Array.isArray(rows)) return { status: 'unavailable' };
	// Check the entire batch before returning even a row-specific diagnostic.
	const employees: PayrollLine[] = [];
	const slotGetters: PropertyDescriptor['get'][] = [];
	const count = rows.length;
	for (let index = 0; index < count; index++) {
		// Track missing slots on reactive arrays and reject inherited rows.
		const slot = Object.getOwnPropertyDescriptor(rows, index);
		if (!(index in rows) || !slot) return { status: 'unavailable' };
		slotGetters.push(slot.get);
		const employee: PayrollLine = rows[index];
		if (!matches(active, employee)) return { status: 'unavailable' };
		employees.push(employee);
	}
	const result = previewEmployees(run, employees);
	rows = run.employees;
	if (!Array.isArray(rows) ||
		employees.some((employee, index) => !(index in rows) || !Object.hasOwn(rows, index) ||
			rows[index] !== employee || !matches(active, employee))) return { status: 'unavailable' };
	// A later slot getter can change an earlier row. Recheck without invoking slot getters again.
	for (const [index, employee] of employees.entries()) {
		const slot = Object.getOwnPropertyDescriptor(rows, index);
		if (!(index in rows) || !slot ||
			('value' in slot ? rows[index] !== employee : !slot.get || slot.get !== slotGetters[index]) ||
			!matches(active, employee)) return { status: 'unavailable' };
	}
	if (run.employees !== rows || rows.length !== count ||
		!matches(active, run) || !matches(active, scope)) return { status: 'unavailable' };
	return result;
}

function previewEmployees(run: PayrollRun, employees: readonly PayrollLine[]): PayrollPreview {
	const { period } = run;
	if (typeof period !== 'string' || !/^\d{4}-(0[1-9]|1[0-2])$/.test(period) ||
		period < '2019-01') return { status: 'invalidPeriod' };
	if (run.currency !== 'CNY') return { status: 'invalidCurrency' };
	if (!employees.length) return { status: 'empty' };

	const seen = new SvelteSet<string>();
	const payslips: Payslip[] = [];
	const totals = {
		grossFen: 0n, employeeInsuranceFen: 0n, employerInsuranceFen: 0n,
		employeeHousingFen: 0n, employerHousingFen: 0n, iitFen: 0n, netFen: 0n
	};
	for (const [index, employee] of employees.entries()) {
		const line = index + 1;
		const { employeeId, grossFen, otherDeductionsFen, reported } = employee;
		if (!validId(employeeId)) return { status: 'invalidEmployee', line };
		if (seen.has(employeeId)) return { status: 'duplicate', line };
		seen.add(employeeId);
		if (!nonnegative(grossFen) || !nonnegative(otherDeductionsFen)) return { status: 'invalidAmount', line };
		const prior = checkedHistory(employee.prior, period);
		if (prior === undefined) return { status: 'invalidHistory', line };
		const shares = contributions(employee.contributions);
		if (!shares) return { status: 'invalidContribution', line };
		const personalFen = shares.employeeInsuranceFen + shares.employeeHousingFen;
		const tax = withholding(grossFen, prior, otherDeductionsFen, personalFen);
		const netFen = grossFen - personalFen - tax.iitFen;
		if (netFen < 0n) return { status: 'negativeNet', line };
		const slip = { employeeId, grossFen, ...shares, ...tax, netFen };
		if (reported !== undefined && deductionKeys.some(key => reported?.[key] !== slip[key])) {
			return { status: 'mismatch', line };
		}
		payslips.push(slip);
		totals.grossFen += grossFen;
		for (const key of deductionKeys) totals[key] += slip[key];
	}
	return { status: 'valid', period, totals, payslips };
}
