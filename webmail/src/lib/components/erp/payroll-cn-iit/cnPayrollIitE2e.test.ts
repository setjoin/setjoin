import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, describe, expect, it } from 'vitest';
import PayrollRunPreview from './PayrollRunPreview.svelte';
import { copy } from './copy';
import { basic, insured, run, scope } from './fixtures';
import { validatePayrollRun, type PayrollLine, type PayrollRun } from './payroll';

const text = copy.en;
const cny = new Intl.NumberFormat('en-US', { style: 'currency', currency: 'CNY' });

// A batch shows the run total first, followed by the selected employee's amount.
function expectAmounts(label: string, ...yuan: number[]) {
	const fields = screen.getAllByText(label, { selector: 'dt' });
	expect(fields.map(field => field.nextElementSibling?.textContent)).toEqual(yuan.map(cny.format));
}

function month(period: string, employee: PayrollLine): PayrollRun {
	return { ...run, period, employees: [employee] };
}

// Carry the actual personal charges and withholding into the next employer snapshot.
function historyThrough(snapshot: PayrollRun): NonNullable<PayrollLine['prior']> {
	const result = validatePayrollRun(scope, snapshot);
	if (result.status !== 'valid') throw new Error(result.status);
	const { prior, otherDeductionsFen } = snapshot.employees[0];
	const slip = result.payslips[0];
	return {
		through: result.period,
		months: (prior?.months ?? 0) + 1,
		grossFen: (prior?.grossFen ?? 0n) + slip.grossFen,
		deductionsFen: (prior?.deductionsFen ?? 0n) + slip.employeeInsuranceFen +
			slip.employeeHousingFen + otherDeductionsFen,
		withheldFen: slip.previouslyWithheldFen + slip.iitFen
	};
}

afterEach(() => cleanup());

describe('CN payroll preview and cumulative IIT (#1982)', () => {
	it('carries excess withholding across a bracket change and resets in January', async () => {
		const october = month('2026-10', insured);
		const { rerender } = render(PayrollRunPreview, { enabled: true, scope, run: october });
		expectAmounts(text.allowanceFen, 5_000);
		expectAmounts(text.taxableFen, 13_000);
		expectAmounts(text.iitFen, 390);
		expectAmounts(text.netFen, 17_860);

		const november = month('2026-11', {
			...insured, prior: historyThrough(october), otherDeductionsFen: 1_525_000n
		});
		await rerender({ run: november });
		expectAmounts(text.allowanceFen, 10_000);
		expectAmounts(text.taxableFen, 11_000);
		expectAmounts(text.cumulativeIitFen, 330);
		expectAmounts(text.previouslyWithheldFen, 390);
		expectAmounts(text.iitFen, 0);
		expectAmounts(text.netFen, 18_250);

		const december = month('2026-12', {
			...insured, prior: historyThrough(november), grossFen: 3_300_000n
		});
		await rerender({ run: december });
		expectAmounts(text.allowanceFen, 15_000);
		expectAmounts(text.taxableFen, 37_000);
		expect(screen.getByText(text.rate).nextElementSibling?.textContent).toBe('10%');
		expectAmounts(text.quickDeductionFen, 2_520);
		expectAmounts(text.cumulativeIitFen, 1_180);
		expectAmounts(text.previouslyWithheldFen, 390);
		expectAmounts(text.iitFen, 790);
		expectAmounts(text.netFen, 30_460);

		await rerender({ run: month('2027-01', { ...insured, prior: historyThrough(december) }) });
		expect(screen.getByRole('status')).toHaveTextContent(text.invalidHistory);
		expect(screen.queryByText(text.cumulative)).toBeNull();
		await rerender({ run: month('2027-01', insured) });
		expectAmounts(text.allowanceFen, 5_000);
		expectAmounts(text.previouslyWithheldFen, 0);
		expectAmounts(text.quickDeductionFen, 0);
		expectAmounts(text.iitFen, 390);
	});

	it('reconciles rounded scheme charges and removes the entire batch on a one-fen discrepancy', async () => {
		const { contributions } = insured;
		const employee = {
			...insured,
			contributions: {
				...contributions,
				pension: { ...contributions.pension, baseFen: 1_000_050n },
				// Both personal charges land on half a fen and round up independently.
				medical: { ...contributions.medical, baseFen: 1_000_025n },
				unemployment: { ...contributions.unemployment, baseFen: 1_000_100n },
				housingFund: { ...contributions.housingFund, employerBps: 1_200n }
			},
			reported: {
				employeeInsuranceFen: 105_006n, employerInsuranceFen: 255_011n,
				employeeHousingFen: 70_000n, employerHousingFen: 120_000n,
				iitFen: 39_000n, netFen: 1_785_994n
			}
		} satisfies PayrollLine;
		const colleague = { ...basic, grossFen: 500_050n };
		const batch = { ...run, employees: [colleague, employee] };
		const { rerender } = render(PayrollRunPreview, { enabled: true, scope, run: batch });
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: employee.employeeId } });
		expect(screen.getByRole('status')).toHaveTextContent(employee.employeeId);
		expectAmounts(text.employeeInsuranceFen, 1_050.06, 1_050.06);
		expectAmounts(text.employerInsuranceFen, 2_550.11, 2_550.11);
		expectAmounts(text.employeeHousingFen, 700, 700);
		expectAmounts(text.employerHousingFen, 1_200, 1_200);
		expectAmounts(text.taxableFen, 12_999.94);
		expectAmounts(text.iitFen, 390.02, 390);
		expectAmounts(text.netFen, 22_860.42, 17_859.94);

		// The employer total and take-home pay still balance after this reclassification.
		const reported = {
			...employee.reported, employerInsuranceFen: 255_010n, employerHousingFen: 120_001n
		};
		await rerender({ run: { ...batch, employees: [colleague, { ...employee, reported }] } });
		expect(screen.getByRole('status')).toHaveTextContent(`${text.line} 2`);
		expect(screen.getByRole('status')).toHaveTextContent(text.mismatch);
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.queryByText(text.netFen)).toBeNull();
		expect(screen.queryByText(text.cumulative)).toBeNull();

		await rerender({ run: batch });
		expect(screen.getByRole('combobox')).toHaveValue(colleague.employeeId);
		expectAmounts(text.iitFen, 390.02, 0.02);
		expectAmounts(text.netFen, 22_860.42, 5_000.48);
	});

	it.each(['workInjury', 'maternity'] as const)(
		'rejects an employee rate for %s even when the charge rounds to zero',
		async scheme => {
			const contribution = { baseFen: 1_000n, employeeBps: 1n, employerBps: 60n };
			const employee = {
				...basic, contributions: { ...basic.contributions, [scheme]: contribution }
			};
			const { rerender } = render(PayrollRunPreview, {
				enabled: true, scope, run: month(run.period, employee)
			});
			expect(screen.getByRole('status')).toHaveTextContent(text.invalidContribution);
			expect(screen.queryByText(text.netFen)).toBeNull();

			const contributions = {
				...employee.contributions, [scheme]: { ...contribution, employeeBps: 0n }
			};
			await rerender({ run: month(run.period, { ...employee, contributions }) });
			expectAmounts(text.employerInsuranceFen, 0.06);
			expectAmounts(text.employeeInsuranceFen, 0);
			expectAmounts(text.netFen, 5_000);
		}
	);
});
