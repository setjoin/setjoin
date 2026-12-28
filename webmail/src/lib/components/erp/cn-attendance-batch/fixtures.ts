import type { ActiveSnapshot, Context, Distribution, ShiftException } from './validator';

const company = { tenantId: 'tenant-a', companyId: 'company-a' };
const scope = { ...company, identityId: 'reviewer-a' };

export const context: Context = { ...scope, canReviewAttendance: true, canDistribute: true };

export const exception: ShiftException = {
	...company,
	id: 'exception-1',
	orgPath: 'Operations / Receiving',
	employee: 'Chen Lin',
	shift: 'Night',
	proposedCorrection: 'Use the scheduled shift end for the missing clock entry.',
	startUtc: '2028-02-29T22:15:00Z',
	endUtc: '2028-03-01T06:15:00Z',
	kind: 'missingPunch'
};

export const order: Distribution = {
	...company,
	id: 'order-1',
	product: 'Green tea',
	destination: 'East depot',
	dispatchOn: '2028-02-29',
	minShelfDays: 2,
	outstanding: 12,
	batches: [
		{ ...company, id: 'later', expiresOn: '2028-03-05', available: 6, quality: 'released' },
		{ ...company, id: 'held', expiresOn: '2028-03-02', available: 4, quality: 'held' },
		{ ...company, id: 'short', expiresOn: '2028-03-01', available: 8, quality: 'released' },
		{ ...company, id: 'first', expiresOn: '2028-03-02', available: 3, quality: 'released' },
		{ ...company, id: 'expired', expiresOn: '2028-02-29', available: 9, quality: 'released' }
	]
};

export const snapshot: ActiveSnapshot = {
	...scope,
	state: 'active',
	exceptions: [exception],
	orders: [order]
};
