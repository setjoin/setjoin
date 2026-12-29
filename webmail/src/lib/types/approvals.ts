export type ApprovalStatus = 'pending' | 'approved' | 'applied' | 'denied' | 'cancelled' | 'expired' | 'skipped' | 'apply_failed';
// Only these consumers have a personal workflow. Other administrative
// approvals use dedicated consoles and cannot be acted on here.
export const approvalConsumerLabels = {
	'rbac.jit_activation': 'approvals.consumer.rbac',
	'mail.external_send': 'approvals.consumer.mail_external',
	'mail.group_moderation': 'approvals.consumer.mail_group',
	'guest.invite': 'approvals.consumer.guest_invite',
	'drive.access': 'approvals.consumer.drive_access',
	'drive.share': 'approvals.consumer.drive_share',
	'drive.export': 'approvals.consumer.drive_export',
} as const;

export type ConsumerType = keyof typeof approvalConsumerLabels;

export function isPersonalApproval(request: ApprovalRequest): boolean {
	if (!request || !Object.hasOwn(request, 'consumerType')) return false;
	const { consumerType } = request;
	return typeof consumerType === 'string' && Object.hasOwn(approvalConsumerLabels, consumerType);
}

export interface DriveAccessApprovalPayload {
	nodeId: string;
	spaceId: string;
	requestedCapabilities: string[];
	requestedPropagation: 'self' | 'children' | 'subtree';
	requestedExpiresAt: string;
	requestedMaxUses?: number | null;
	emergency: boolean;
	reason: string;
	expectedEpoch: string;
	grantId?: string | null;
}

/** Optional approval-time narrowing. The reducer independently proves every
 * value is a subset of the request and still satisfies the current policy. */
export interface DriveAccessDecisionInput {
	capabilities: string[];
	propagation: 'self' | 'children' | 'subtree';
	expiresAt: string;
	maxUses?: number;
	expectedEpoch: string;
}

export interface ApprovalRequest {
	id: number;
	consumerType: ConsumerType;
	requesterUserId?: number; // absent for mail.group_moderation (external sender, no internal user)
	requesterName?: string; // legacy/enriched response only; base list rows omit it
	requesterEmail?: string; // legacy/enriched response only; base list rows omit it
	subject: string;
	payload?: Record<string, unknown>; // returned only for guest invitation and Drive access evidence
	status: ApprovalStatus;
	approverKind: 'user' | 'role_group';
	approverRef: number;
	approverName?: string;
	decidedByUserId?: number;
	decidedByName?: string;
	decisionComment?: string;
	createdAt: string;
	expiresAt: string;
	decidedAt?: string;
	// For mail consumers - the held message body for iframe sandbox
	heldMessageHtml?: string;
}

export interface ApprovalsResponse {
	pendingForMe: ApprovalRequest[];
	myRequests: ApprovalRequest[];
}
