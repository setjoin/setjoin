import type { Email } from '$lib/types/jmap';

export const advisoryLabels = ['normal', 'personal', 'private', 'confidential'] as const;
export type AdvisoryLabel = typeof advisoryLabels[number];
// 'restricted' is a local request, never a wire sensitivity value.
export type SensitivityChoice = AdvisoryLabel | 'restricted';
export const actions = ['forward', 'download', 'print'] as const;
export type RestrictedAction = typeof actions[number];
export type SensitivityPolicy =
	| { kind: 'advisory'; label: AdvisoryLabel }
	| { kind: 'enforceable'; blocked: readonly RestrictedAction[] };
export type RecipientAuthorization = 'authorized' | 'unauthorized' | 'unknown';

export function isAdvisoryLabel(value: unknown): value is AdvisoryLabel {
	return advisoryLabels.some((label) => label === value);
}

export function requestedPolicy(choice: SensitivityChoice): SensitivityPolicy {
	return isAdvisoryLabel(choice)
		? { kind: 'advisory', label: choice }
		: { kind: 'enforceable', blocked: actions };
}

// Structured message metadata can only restrict UI actions. Never infer rights
// from legacy sensitivity text, message headers or sender-controlled content.
export function messagePolicy(message: Pick<Email, 'sensitivity' | 'sensitivityPolicy'>): SensitivityPolicy {
	const policy = message.sensitivityPolicy;
	if (policy === undefined) {
		const label = typeof message.sensitivity === 'string' ? message.sensitivity.toLowerCase() : undefined;
		return { kind: 'advisory', label: isAdvisoryLabel(label) ? label : 'normal' };
	}
	if (policy?.kind === 'advisory' && !('blocked' in policy) && isAdvisoryLabel(policy.label)) return policy;
	if (policy?.kind === 'enforceable' && Array.isArray(policy.blocked) &&
		policy.blocked.length && policy.blocked.every((action) => actions.includes(action))) {
		return { kind: 'enforceable', blocked: actions.filter((action) => policy.blocked.includes(action)) };
	}
	// A present but unreadable policy must not restore any command.
	return { kind: 'enforceable', blocked: actions };
}

export function blocks(policy: SensitivityPolicy, action: RestrictedAction): boolean {
	return policy.kind === 'enforceable' && policy.blocked.includes(action);
}

// List, full-message and thread reads may project different fields. Combine
// only same-message restrictions, preserving the caller's body and identity.
export function withKnownSensitivity(message: Email, other?: Email): Email {
	if (!other || message === other || message.id !== other.id) return message;
	const known = messagePolicy(other);
	const current = messagePolicy(message);
	if (known.kind === 'advisory') {
		if (current.kind !== 'advisory' || current.label !== 'normal' || known.label === 'normal') return message;
		return { ...message, sensitivityPolicy: known };
	}
	const blocked = actions.filter((action) => blocks(current, action) || blocks(known, action));
	return { ...message, sensitivityPolicy: { kind: 'enforceable', blocked } };
}

export function threadContext(message: Email, thread: readonly Email[]): Email {
	return withKnownSensitivity(message, thread.find((item) => item.id === message.id));
}

// Setjoin has no protected submission transport. Even a complete set of
// explicit grants cannot authorize the ordinary EmailSubmission/set path.
export function submissionRefusal(
	policy: SensitivityPolicy,
	recipients: readonly { email: string }[],
	grants?: ReadonlyMap<string, RecipientAuthorization>,
) {
	if (policy.kind === 'advisory') return null;
	let authorization: RecipientAuthorization = recipients.length ? 'authorized' : 'unknown';
	for (const { email } of recipients) {
		const grant = grants?.get(email);
		if (grant === 'unauthorized') {
			authorization = grant;
			break;
		}
		if (grant !== 'authorized') authorization = 'unknown';
	}
	return { reason: 'unavailable' as const, authorization };
}
