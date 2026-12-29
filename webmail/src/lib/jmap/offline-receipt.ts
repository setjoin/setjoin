import type { JmapMethodResponse } from '$lib/types/jmap';
import type { QueuedMail } from '$lib/offline/personalQueue';

type Disposition = 'ack' | 'transport' | 'stateMismatch' | 'rejected' | 'forbidden';

const ERROR_URN = 'urn:ietf:params:jmap:error:';

/** Only a known method refusal proves the write did not commit. */
export function rejected(type: unknown): Disposition | null {
	if (typeof type !== 'string') return null;
	const code = type.startsWith(ERROR_URN) ? type.slice(ERROR_URN.length) : type;
	switch (code) {
		case 'stateMismatch':
		case 'forbidden':
			return code;
		case 'serverUnavailable':
		case 'rateLimit':
			return 'transport';
		case 'accountNotFound':
		case 'accountNotSupportedByMethod':
		case 'accountReadOnly':
		case 'unknownMethod':
		case 'invalidArguments':
		case 'invalidResultReference':
		case 'notFound':
		case 'requestTooLarge':
			return 'rejected';
		default:
			// RFC 8620 §3.6.2 permits partial effects for serverPartialFail.
			// Setjoin also emits serverFail on unknown commit in the gateway's
			// http/submission.rs and http/mod.rs. Never guess from the detail.
			return null;
	}
}

function record(value: unknown): value is Record<string, unknown> {
	if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
	const prototype = Object.getPrototypeOf(value);
	return prototype === Object.prototype || prototype === null;
}

/** One claimed action has exactly one outcome, for the expected account. */
export function classifyReceipt(
	action: QueuedMail, response: JmapMethodResponse, account: string, resolved: string,
): Disposition | null {
	if (!record(response) || !Object.hasOwn(response, 'accountId') ||
		response.accountId !== account || response.type !== undefined) return null;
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
		if (!record(map)) return null;
		const keys = Object.keys(map);
		if (!keys.length) continue;
		if (outcome || keys.length !== 1 || keys[0] !== resolved) return null;
		const value: unknown = (map as Record<string, unknown>)[resolved];
		if (key === negative) {
			// An exact notCreated/notUpdated/notDestroyed entry is itself a
			// negative receipt, even when its reason is unknown to this client.
			if (!record(value) || !Object.hasOwn(value, 'type') ||
				typeof value.type !== 'string' || !value.type.trim()) return null;
			outcome = rejected(value.type) ?? 'rejected';
		} else if (mode === 'updated' && key === 'updated' && value === null) {
			outcome = 'ack';
		} else if (mode === 'created' && key === 'created' &&
			record(value) && Object.hasOwn(value, 'id') && typeof value.id === 'string' &&
			/^[A-Za-z0-9_-]{1,255}$/.test(value.id)) {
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
