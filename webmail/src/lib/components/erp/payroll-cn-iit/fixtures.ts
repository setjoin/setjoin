import type { CompanyScope, PayrollLine, PayrollRun } from './payroll';

export const scope: CompanyScope = {
	tenantId: 'tenant-a', companyId: 'company-a', identityId: 'viewer-a',
	authGeneration: 1, capabilityGeneration: 1
};

export const scopeChanges: Partial<CompanyScope>[] = [
	{ tenantId: 'tenant-b' },
	{ companyId: 'company-b' },
	{ identityId: 'viewer-b' },
	{ authGeneration: 2 },
	{ capabilityGeneration: 2 }
];

const zero = { baseFen: 0n, employeeBps: 0n, employerBps: 0n };

export const basic: PayrollLine = {
	...scope,
	employeeId: 'E-01',
	grossFen: 500_000n,
	otherDeductionsFen: 0n,
	prior: null,
	contributions: {
		pension: zero, medical: zero, unemployment: zero, workInjury: zero, maternity: zero, housingFund: zero
	}
};

// Illustrative inputs, not a city rate schedule.
export const insured: PayrollLine = {
	...basic,
	employeeId: 'E-02',
	grossFen: 2_000_000n,
	otherDeductionsFen: 25_000n,
	contributions: {
		pension: { baseFen: 1_000_000n, employeeBps: 800n, employerBps: 1_600n },
		medical: { baseFen: 1_000_000n, employeeBps: 200n, employerBps: 800n },
		unemployment: { baseFen: 1_000_000n, employeeBps: 50n, employerBps: 50n },
		workInjury: { baseFen: 1_000_000n, employeeBps: 0n, employerBps: 40n },
		maternity: { baseFen: 1_000_000n, employeeBps: 0n, employerBps: 60n },
		housingFund: { baseFen: 1_000_000n, employeeBps: 700n, employerBps: 700n }
	}
};

export const run: PayrollRun = {
	...scope, period: '2026-01', currency: 'CNY', employees: [basic, insured]
};
