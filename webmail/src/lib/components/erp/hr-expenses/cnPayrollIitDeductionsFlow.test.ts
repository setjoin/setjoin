import { beforeEach, describe, expect, it, vi } from 'vitest';
import { httpRequest, problemFromResponse } from '$lib/http';
import {
	createV034Phase2Client, V034RequestError, type V034Request, type V034Routes
} from '$lib/api/erp/v034Phase2';
import { basic, insured, scope as fixtureScope } from '../payroll-cn-iit/fixtures';
import { validatePayrollRun, type PayrollLine, type PayrollRun } from '../payroll-cn-iit/payroll';

vi.mock('$lib/http', async (importOriginal) => ({
	...await importOriginal<typeof import('$lib/http')>(),
	httpRequest: vi.fn()
}));

const routes = {
	erp_migration_batch_create: '/api/fixture/batches',
	erp_migration_mapping_add: '/api/fixture/mappings',
	erp_migration_batch_transition: '/api/fixture/batches/state',
	erp_consolidation_group_create: '/api/fixture/groups',
	erp_intercompany_elimination_post: '/api/fixture/eliminations',
	erp_group_consolidation_totals: '/api/fixture/totals',
	erp_fixed_asset_register: '/api/fixture/assets',
	erp_fixed_asset_depreciate: '/api/fixture/depreciation',
	erp_payroll_run_prepare: '/api/fixture/payroll',
	erp_payroll_run_approve: '/api/fixture/payroll/approve',
	erp_helpdesk_ticket_create: '/api/fixture/tickets',
	erp_helpdesk_ticket_transition: '/api/fixture/tickets/state',
	erp_custom_field_define: '/api/fixture/fields'
} satisfies V034Routes;

const client = createV034Phase2Client(routes);
const send = vi.mocked(httpRequest);
const company = { tenantId: '11', companyId: '9007199254740993' };
const scope = { ...fixtureScope, ...company };
const newHire = { ...basic, ...scope, grossFen: 550_050n };
const returning: PayrollLine = {
	...insured, ...scope,
	contributions: {
		...insured.contributions,
		housingFund: { ...insured.contributions.housingFund, employerBps: 1_200n }
	},
	otherDeductionsFen: 324_995n,
	prior: {
		through: '2026-02', months: 2, grossFen: 4_000_000n,
		deductionsFen: 400_000n, withheldFen: 78_000n
	}
};
const march: PayrollRun = {
	...scope, period: '2026-03', currency: 'CNY', employees: [newHire, returning]
};
const prepare = {
	...company, periodStart: '2026-03-01', periodEnd: '2026-03-31',
	grossMinor: 2_550_050, socialMinor: 175_000, taxMinor: 31_503, netMinor: 2_343_547
} satisfies V034Request<'erp_payroll_run_prepare'>;
const approval = { ...company, runId: '9007199254740995' };
const enabled = { enabled: true };

beforeEach(() => {
	send.mockReset();
});

describe('CN social insurance and cumulative IIT (#1982)', () => {
	it('rounds IIT per employee and sends only current employee deductions to V034', async () => {
		const result = validatePayrollRun(scope, march);
		if (result.status !== 'valid') throw new Error(result.status);
		expect(result.payslips).toMatchObject([
			{
				employeeId: newHire.employeeId, allowanceFen: 500_000n, taxableFen: 50_050n,
				ratePercent: 3n, iitFen: 1_502n, netFen: 548_548n
			},
			{
				employeeId: returning.employeeId, allowanceFen: 1_500_000n, taxableFen: 3_600_005n,
				ratePercent: 10n, quickDeductionFen: 252_000n, cumulativeIitFen: 108_001n,
				previouslyWithheldFen: 78_000n, iitFen: 30_001n, netFen: 1_794_999n
			}
		]);
		const { totals } = result;
		expect(totals).toStrictEqual({
			grossFen: 2_550_050n, employeeInsuranceFen: 105_000n, employerInsuranceFen: 255_000n,
			employeeHousingFen: 70_000n, employerHousingFen: 120_000n, iitFen: 31_503n, netFen: 2_343_547n
		});

		const request = {
			...company, periodStart: '2026-03-01', periodEnd: '2026-03-31',
			grossMinor: totals.grossFen, socialMinor: totals.employeeInsuranceFen + totals.employeeHousingFen,
			taxMinor: totals.iitFen, netMinor: totals.netFen
		};
		send.mockResolvedValueOnce(Response.json(approval.runId)).mockResolvedValueOnce(Response.json(null));
		const runId = await client.payrollRunPrepare(request, enabled);
		expect(runId).toBe(approval.runId);
		expect(send).toHaveBeenCalledOnce();
		await expect(client.payrollRunApprove({ ...company, runId }, enabled)).resolves.toBeNull();

		const post = {
			method: 'POST', cache: 'no-store',
			headers: {
				'X-Tenant-Id': company.tenantId, 'X-Company-Id': company.companyId, 'content-type': 'application/json'
			},
			onError: problemFromResponse, signal: undefined, stillCurrent: undefined
		};
		expect(send.mock.calls).toStrictEqual([
			[routes.erp_payroll_run_prepare, { ...post, body: JSON.stringify(prepare) }],
			[routes.erp_payroll_run_approve, { ...post, body: JSON.stringify(approval) }]
		]);
	});

	it('reduces withholding by one fen when five more deductible fen bring income to the ceiling', () => {
		const corrected = { ...returning, otherDeductionsFen: 325_000n };
		const result = validatePayrollRun(scope, { ...march, employees: [corrected] });
		expect(result).toMatchObject({
			status: 'valid', payslips: [{
				taxableFen: 3_600_000n, ratePercent: 3n, quickDeductionFen: 0n,
				cumulativeIitFen: 108_000n, iitFen: 30_000n, netFen: 1_795_000n
			}]
		});
	});

	it('rejects a balanced payslip that shifts one fen from insurance to IIT', () => {
		const reported = {
			employeeInsuranceFen: 105_000n, employerInsuranceFen: 255_000n,
			employeeHousingFen: 70_000n, employerHousingFen: 120_000n,
			iitFen: 30_001n, netFen: 1_794_999n
		};
		const shifted = { ...reported, employeeInsuranceFen: 104_999n, iitFen: 30_002n };
		expect(validatePayrollRun(scope, {
			...march, employees: [newHire, { ...returning, reported }]
		}).status).toBe('valid');
		expect(validatePayrollRun(scope, {
			...march, employees: [newHire, { ...returning, reported: shifted }]
		})).toStrictEqual({ status: 'mismatch', line: 2 });
	});

	it.each(['workInjury', 'maternity'] as const)('rejects an employee share of %s', scheme => {
		const contributions = {
			...returning.contributions,
			[scheme]: { ...returning.contributions[scheme], employeeBps: 1n }
		};
		expect(validatePayrollRun(scope, {
			...march, employees: [newHire, { ...returning, contributions }]
		})).toStrictEqual({ status: 'invalidContribution', line: 2 });
	});
});

describe('Human-only payroll access (#1982)', () => {
	it('withholds even the line error when a later payslip belongs to a stale session', () => {
		const invalid = { ...newHire, grossFen: -1n };
		const run = { ...march, employees: [invalid, returning] };
		expect(validatePayrollRun(scope, run)).toStrictEqual({ status: 'invalidAmount', line: 1 });
		expect(validatePayrollRun(null, run)).toStrictEqual({ status: 'unavailable' });
		for (const change of [
			{ identityId: 'viewer-b' }, { companyId: '9007199254740992' }, { tenantId: '12' },
			{ authGeneration: scope.authGeneration + 1 }, { capabilityGeneration: scope.capabilityGeneration + 1 }
		]) {
			expect(validatePayrollRun(scope, {
				...run, employees: [invalid, { ...returning, ...change }]
			})).toStrictEqual({ status: 'unavailable' });
		}
	});

	it('requires an explicit capability for each command', async () => {
		await expect(client.payrollRunPrepare(prepare)).rejects.toThrow('ERP is disabled');
		await expect(client.payrollRunApprove(approval, { enabled: false })).rejects.toThrow('ERP is disabled');
		expect(send).not.toHaveBeenCalled();
	});

	it.each([
		{ agentGrantId: 'grant-1' }, { agentGrantId: '' }, { actorId: '7' },
		{ preparedBy: '7' }, { approvedBy: '8' }
	])('refuses client-supplied authority %o before dispatch', async authority => {
		const draft = { ...prepare, ...authority };
		const decision = { ...approval, ...authority };
		await expect(client.payrollRunPrepare(draft, enabled)).rejects.toThrow('Unexpected ERP request field');
		await expect(client.payrollRunApprove(decision, enabled)).rejects.toThrow('Unexpected ERP request field');
		expect(send).not.toHaveBeenCalled();
	});

	it('discards the prepared run ID if payroll access changes before the response arrives', async () => {
		let generation = scope.capabilityGeneration;
		const response = Response.json(approval.runId);
		const transport = Promise.withResolvers<Response>();
		send.mockReturnValueOnce(transport.promise);
		const pending = client.payrollRunPrepare(prepare, {
			...enabled, stillCurrent: () => generation === scope.capabilityGeneration
		});
		expect(send).toHaveBeenCalledOnce();
		generation++;
		transport.resolve(response);
		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
		expect(response.bodyUsed).toBe(false);
	});

	// The adapter checks the direct user. An agent grant yields a session denial even for a matching actor.
	it('propagates the session denial on both commands without replay', async () => {
		send.mockRejectedValue(Object.assign(new Error('Unauthorized'), { status: 401 }));
		const denial = { name: 'V034RequestError', problem: { status: 401 } };
		await expect(client.payrollRunPrepare(prepare, enabled)).rejects.toMatchObject(denial);
		await expect(client.payrollRunApprove(approval, enabled)).rejects.toMatchObject(denial);
		expect(send).toHaveBeenCalledTimes(2);
	});

	it('exposes only the redacted refusal when the preparer cannot approve the run', async () => {
		const refusal = await problemFromResponse(Response.json({
			code: 'forbidden', detail: 'Same preparer', runId: approval.runId
		}, { status: 403 }));
		send.mockRejectedValueOnce(refusal);
		const error = await client.payrollRunApprove(approval, enabled).catch((cause: unknown) => cause);
		if (!(error instanceof V034RequestError)) throw new Error('Expected a payroll refusal');
		expect(error.problem).toStrictEqual({ status: 403, code: 'forbidden' });
		expect(send).toHaveBeenCalledOnce();
	});
});
