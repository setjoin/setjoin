const actions = ['rewrite', 'translate', 'summarize', 'analyze'] as const;

/** Exact half-open UTF-16 range in one revision of the host's plain text. */
export interface AssistScope {
	readonly action: (typeof actions)[number];
	readonly objectId: string;
	readonly revision: string;
	readonly start: number;
	readonly end: number;
}

export interface AssistApproval extends AssistScope {
	readonly tenantId: string;
	readonly accountId: string;
	readonly approvalId: string;
	readonly status: 'approved' | 'revoked';
	readonly expiresAtMs: number;
	readonly processorId: string;
	readonly processing: 'local' | 'external';
	readonly processingLocation: string;
	readonly retentionPolicy: string;
	readonly exitMechanism: string;
}

/** The trusted host supplies fresh authority, clock and document state at every step. */
export interface AssistContext {
	readonly tenantId: string;
	readonly accountId: string;
	readonly online: boolean;
	readonly nowMs: number;
	readonly approval: AssistApproval | null;
	readonly source: {
		readonly tenantId: string;
		readonly objectId: string;
		readonly revision: string;
		readonly text: string;
		readonly canRead: boolean;
		readonly canWrite: boolean;
	};
}

export interface AssistPreview {
	readonly requestId: string;
	readonly approval: AssistApproval;
	readonly text: string;
	readonly preparedAtMs: number;
}

export interface AssistResponse {
	readonly requestId: string;
	readonly processorId: string;
	readonly resultId: string;
	readonly text: string;
}

export interface AssistResult {
	readonly text: string;
	readonly trace: {
		readonly requestId: string;
		readonly approval: AssistApproval;
		readonly authorizedAtMs: number;
		readonly resultId: string;
		readonly receivedAtMs: number;
	};
}

function validText(value: unknown, multiline = false): value is string {
	if (typeof value !== 'string' || !value.trim()) return false;
	for (const char of value) {
		if (multiline && (char === '\n' || char === '\r' || char === '\t')) continue;
		const code = char.charCodeAt(0);
		if (code < 32 || (code >= 127 && code <= 159)) return false;
	}
	return true;
}

function identifier(value: unknown): boolean {
	return validText(value) && value === value.trim();
}

// Compare every field in the allowlisted snapshot, including policy changes under the same ID.
function matchesApproval(expected: AssistApproval, actual: AssistApproval): boolean {
	const keys = Object.keys(expected) as (keyof AssistApproval)[];
	return keys.every(key => Object.hasOwn(actual, key) && actual[key] === expected[key]);
}

function current(context: AssistContext, preview: AssistPreview, since: number): boolean {
	const { approval, text } = preview;
	const { source, nowMs } = context;
	return context.online === true && Number.isSafeInteger(nowMs) && nowMs >= since &&
		nowMs < approval.expiresAtMs && context.tenantId === approval.tenantId &&
		context.accountId === approval.accountId && !!context.approval &&
		matchesApproval(approval, context.approval) && source?.canRead === true &&
		source.tenantId === approval.tenantId && source.objectId === approval.objectId &&
		source.revision === approval.revision && typeof source.text === 'string' &&
		approval.end <= source.text.length && source.text.slice(approval.start, approval.end) === text;
}

/** A preview stays local. A missing or mismatched grant never selects a fallback processor. */
export function prepareAssist(context: AssistContext, request: AssistScope & { readonly requestId: string }) {
	const { approval: grant, source, nowMs } = context;
	if (!grant || grant.status !== 'approved' || typeof source?.text !== 'string') return null;
	const { requestId, action, objectId, revision, start, end } = request;
	const { tenantId, accountId, approvalId, expiresAtMs, processorId, processing,
		processingLocation, retentionPolicy, exitMechanism } = grant;
	if (![requestId, objectId, revision, tenantId, accountId, approvalId, processorId].every(identifier) ||
		!actions.includes(action) || !Number.isSafeInteger(start) || !Number.isSafeInteger(end) ||
		start < 0 || start >= end || end > source.text.length || !Number.isSafeInteger(expiresAtMs) ||
		(processing !== 'local' && processing !== 'external') || !validText(processingLocation) ||
		!validText(retentionPolicy) || !validText(exitMechanism)) return null;

	const approval: AssistApproval = Object.freeze({
		tenantId, accountId, approvalId, status: 'approved', expiresAtMs,
		action, objectId, revision, start, end, processorId, processing,
		processingLocation, retentionPolicy, exitMechanism
	});
	const text = source.text.slice(start, end);
	const preview = Object.freeze({ requestId, approval, text, preparedAtMs: nowMs });
	if (!validText(text, true) || !current(context, preview, 0)) return null;
	return consentStep(preview);
}

function consentStep(preview: AssistPreview) {
	function authorize(
		context: AssistContext,
		consent: { readonly preview: AssistPreview; readonly decision: 'allow' | 'deny' } | null
	) {
		if (consent?.decision !== 'allow' || consent.preview !== preview ||
			!current(context, preview, preview.preparedAtMs)) return null;
		return reviewStep(preview, context.nowMs);
	}
	return Object.freeze({ preview, authorize });
}

function reviewStep(preview: AssistPreview, authorizedAtMs: number) {
	const { requestId, approval, text } = preview;
	const { processorId, processing, processingLocation, action } = approval;
	// Only this projection is eligible for handoff. Keep identity and document metadata local.
	const payload = Object.freeze({ requestId, processorId, processing, processingLocation, action, text });

	function review(context: AssistContext, response: AssistResponse) {
		if (!current(context, preview, authorizedAtMs) || response?.requestId !== requestId ||
			response.processorId !== processorId) return null;
		const { resultId, text } = response;
		if (!identifier(resultId) || !validText(text, true)) return null;
		const trace = Object.freeze({ requestId, approval, authorizedAtMs, resultId, receivedAtMs: context.nowMs });
		return confirmationStep(preview, Object.freeze({ trace, text }));
	}
	return Object.freeze({ payload, review });
}

function confirmationStep(preview: AssistPreview, result: AssistResult) {
	function planWriteback(
		context: AssistContext,
		confirmation: { readonly result: AssistResult; readonly decision: 'confirm' | 'reject' } | null
	) {
		if (confirmation?.decision !== 'confirm' || confirmation.result !== result ||
			!current(context, preview, result.trace.receivedAtMs) || context.source.canWrite !== true) return null;
		return Object.freeze({ ...result, confirmedAtMs: context.nowMs });
	}
	return Object.freeze({ result, planWriteback });
}
