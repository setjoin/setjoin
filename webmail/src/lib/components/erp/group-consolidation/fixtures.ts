import type { ConsolidationScope, ConsolidationSnapshot, IntercompanyBalance } from './preview';

// Synthetic inputs shared only by the unit and DOM tests.
const context = { scopeKey: 'group-v1', tenantId: 'tenant-a', activeCompanyId: 'North' };

export const scope: ConsolidationScope = {
	...context,
	role: 'group_consolidation',
	readOnly: true,
	companyIds: ['North', 'South', 'West']
};

export const balance: IntercompanyBalance = {
	reference: 'IC-101',
	tenantId: context.tenantId,
	creditorId: 'North',
	debtorId: 'South',
	currency: 'EUR',
	receivableMinor: 123456,
	payableMinor: 123456
};

export const snapshot: ConsolidationSnapshot = {
	...context,
	asOf: '2028-02-29',
	currency: balance.currency,
	balances: [balance]
};
