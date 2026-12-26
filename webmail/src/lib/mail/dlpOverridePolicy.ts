/** Stage 0 (#852). Synthetic evidence for an already blocked submission only. */
export type DlpOverrideRequest = Readonly<{
	requestId: number;
	requesterId: number;
	/** Opaque reference covering sender, envelope, final content and attachments. */
	submissionFingerprint: string;
	justification: string;
}>;

export type DlpOverrideReview = Readonly<{
	decisionId: number | null;
	reviewerId: number;
	authority: 'dlp-override' | 'external-send' | 'admin-preview';
	status: 'pending' | 'denied' | 'revoked' | 'approved';
	request: DlpOverrideRequest;
	policyRevision: number;
	decidedAtMs: number | null;
	expiresAtMs: number | null;
}>;

export type DlpOverrideInput = Readonly<{
	nowMs: number;
	request: DlpOverrideRequest;
	review: DlpOverrideReview | null;
	/** Independent snapshot of the complete blocking policy and its current grant. */
	policy?: Readonly<{
		revision: number;
		permitsException: boolean;
		authorizedReviewerId: number | null;
	}> | null;
}>;

type Reason =
	| 'policy-disabled' | 'invalid-request' | 'missing-justification' | 'unapproved'
	| 'wrong-authority' | 'self-review' | 'unauthorized-reviewer' | 'policy-changed'
	| 'request-changed' | 'invalid-window' | 'expired' | 'criteria-met';

function positiveInteger(value: number | null): value is number {
	return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

function assess({ request, policy, review, nowMs }: DlpOverrideInput): Reason {
	if (policy?.permitsException !== true || !positiveInteger(policy.revision)) return 'policy-disabled';
	if (!positiveInteger(request.requestId) || !positiveInteger(request.requesterId) ||
		typeof request.submissionFingerprint !== 'string' || !request.submissionFingerprint.trim()) {
		return 'invalid-request';
	}
	if (typeof request.justification !== 'string' || !request.justification.trim()) return 'missing-justification';
	if (review?.status !== 'approved' || !positiveInteger(review.decisionId)) return 'unapproved';
	if (review.authority !== 'dlp-override') return 'wrong-authority';
	if (review.reviewerId === request.requesterId) return 'self-review';
	if (!positiveInteger(review.reviewerId) || review.reviewerId !== policy.authorizedReviewerId) {
		return 'unauthorized-reviewer';
	}
	if (review.policyRevision !== policy.revision) return 'policy-changed';
	const reviewed = review.request;
	if (!reviewed || reviewed.requestId !== request.requestId || reviewed.requesterId !== request.requesterId ||
		reviewed.submissionFingerprint !== request.submissionFingerprint ||
		reviewed.justification !== request.justification) return 'request-changed';
	if (!positiveInteger(nowMs) || !positiveInteger(review.decidedAtMs) || !positiveInteger(review.expiresAtMs) ||
		review.decidedAtMs > nowMs || review.expiresAtMs <= review.decidedAtMs) return 'invalid-window';
	return nowMs >= review.expiresAtMs ? 'expired' : 'criteria-met';
}

/** Even a candidate leaves the ARCH-042 block intact. No request or audit write occurs. */
export function evaluateDlpOverridePolicy(input: DlpOverrideInput) {
	const { request, review, policy, nowMs } = input;
	const reason = assess(input);
	const outcome = reason === 'criteria-met' ? 'candidate' : 'deny';
	// Keep only scalar evidence and references. Justification stays on the restricted request.
	const audit = Object.freeze({
		outcome, reason, evaluatedAtMs: nowMs,
		requestId: request.requestId,
		requesterId: request.requesterId,
		submissionFingerprint: request.submissionFingerprint,
		policyRevision: policy?.revision ?? null,
		reviewedPolicyRevision: review?.policyRevision ?? null,
		decisionId: review?.decisionId ?? null,
		reviewerId: review?.reviewerId ?? null,
		authority: review?.authority ?? null,
		status: review?.status ?? null,
		decidedAtMs: review?.decidedAtMs ?? null,
		expiresAtMs: review?.expiresAtMs ?? null
	} as const);
	return Object.freeze({ outcome, reason, canSend: false, audit } as const);
}
