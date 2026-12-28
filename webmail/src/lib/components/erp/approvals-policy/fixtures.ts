import type { ActivePolicy, ApprovalTier, PolicyContext } from './policy';

export const context: PolicyContext = {
	tenantId: 'tenant-a',
	companyId: 'company-a',
	identityId: 'reviewer',
	canPreview: true,
};

const approvers = [
	{ id: 'requester', name: 'Sam' },
	{ id: 'a', name: 'Alex' },
	{ id: 'b', name: 'Blair' },
	{ id: 'c', name: 'Casey' },
];

export const first: ApprovalTier = {
	id: 'lead', label: 'Team lead', thresholdMinor: 0n, access: 'active', approvers,
};

export const second: ApprovalTier = {
	id: 'finance', label: 'Finance', thresholdMinor: 50_000n, access: 'active', approvers,
};

export const third: ApprovalTier = {
	id: 'board', label: 'Board', thresholdMinor: 100_000n, access: 'active', approvers,
};

export const policy: ActivePolicy = {
	kind: 'active',
	tenantId: context.tenantId,
	companyId: context.companyId,
	identityId: context.identityId,
	requestId: 'purchase-1',
	revision: 'r1',
	subject: 'Equipment purchase',
	requesterId: 'requester',
	createdAtMs: Date.UTC(2026, 0, 1, 0, 5),
	currency: 'EUR',
	amountMinor: 50_000n,
	tiers: [first, second, third],
};
