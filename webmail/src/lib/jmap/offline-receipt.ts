import type { JmapMethodResponse } from '$lib/types/jmap';
import type { QueuedMail } from '$lib/offline/personalQueue';

type Disposition = 'ack' | 'transport' | 'stateMismatch' | 'rejected' | 'forbidden';

export function rejected(type: unknown): Disposition | null {
	if (typeof type !== 'string' || !type) return null;
	if (type === 'stateMismatch') return 'stateMismatch';
	if (type === 'forbidden') return 'forbidden';
	// Only a definite refusal can be retried automatically. A broken connection,
	// an unrecognized envelope or a missing receipt may follow a real commit.
	if (type === 'serverUnavailable' || type === 'rateLimit') return 'transport';
	return 'rejected';
}

/** One claimed action has exactly one outcome, under the expected primary. */
export function classifyReceipt(
	action: QueuedMail, response: JmapMethodResponse, primary: string, resolved: string,
): Disposition | null {
	if (!response || response.accountId !== primary || response.type !== undefined) return null;
	const mode = action.type === 'emailSetDestroy' ? 'destroyed'
		: action.type === 'emailSetUpdate' ? 'updated' : 'created';
	const negative = mode === 'created' ? 'notCreated' : mode === 'updated' ? 'notUpdated' : 'notDestroyed';
	let outcome: Disposition | null = null;
	for (const key of ['created', 'updated', 'destroyed', 'notCreated', 'notUpdated', 'notDestroyed'] as const) {
		const map = response[key];
		if (map == null) continue;
		if (key === 'destroyed') {
			if (!Array.isArray(map)) return null;
			if (!map.length) continue;
			if (outcome || mode !== key || map.length !== 1 || map[0] !== resolved) return null;
			outcome = 'ack';
			continue;
		}
		if (typeof map !== 'object' || Array.isArray(map)) return null;
		const keys = Object.keys(map);
		if (!keys.length) continue;
		if (outcome || keys.length !== 1 || keys[0] !== resolved) return null;
		const value: unknown = (map as Record<string, unknown>)[resolved];
		if (key === negative) {
			if (typeof value !== 'object' || value === null || !('type' in value)) return null;
			outcome = rejected(value.type);
			if (!outcome) return null;
		} else if (mode === 'updated' && key === 'updated' && value === null) {
			outcome = 'ack';
		} else if (mode === 'created' && key === 'created' &&
			value && typeof value === 'object' && !Array.isArray(value) &&
			'id' in value && typeof value.id === 'string' && value.id.trim()) {
			if (action.type === 'emailSubmissionSet') {
				const submission = action.payload.sub as Record<string, unknown>;
				if ('emailId' in value && value.emailId !== submission.emailId) return null;
				if ('heldForApproval' in value && typeof value.heldForApproval !== 'boolean') return null;
			}
			outcome = 'ack';
		} else {
			return null;
		}
	}
	return outcome;
}
