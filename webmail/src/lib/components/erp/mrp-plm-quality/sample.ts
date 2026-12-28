import type { ReviewContext, WorkOrder } from './gate';

const scope = { tenantId: 'sample-tenant', companyId: 'sample-works' };
const record = { ...scope, revoked: false };
const revision = 'B';

export const sampleContext: ReviewContext = { ...scope, reviewerId: 'sample-reviewer', canReview: true };
export const sampleOrder: WorkOrder = {
	...record,
	id: 'WO-204',
	revision,
	ecoId: 'ECO-18',
	equipmentId: 'MX-07',
	startAt: Date.UTC(2027, 0, 4, 0, 15),
	eco: { ...record, id: 'ECO-18', revision },
	quality: { ...record, id: 'QC-53', orderId: 'WO-204', revision },
	equipment: { ...record, id: 'MX-07', maintenanceDueAt: Date.UTC(2027, 0, 8, 23, 30) }
};
