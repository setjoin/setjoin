import { SvelteMap } from 'svelte/reactivity';
import { isCiphertext, withKnownEncryption } from './protectedMail';
import type { Email } from '$lib/types/jmap';
import type { ComposeOpts } from '$lib/stores/compose';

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
	message = withKnownEncryption(message, other);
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
	// A narrower duplicate must not hide an earlier or later restriction.
	return thread.reduce(withKnownSensitivity, message);
}

export function threadWithListSensitivity(thread: Email[], rows: readonly Email[]): Email[] {
	if (!thread.length || !rows.length) return thread;
	const byId = new SvelteMap<string, Email>();
	for (const row of rows) byId.set(row.id, withKnownSensitivity(row, byId.get(row.id)));
	return thread.map((card) => withKnownSensitivity(card, byId.get(card.id)));
}

export function composeSensitivity(message: Email): SensitivityChoice {
	if (isCiphertext(message)) return 'restricted';
	const policy = messagePolicy(message);
	return policy.kind === 'advisory' ? policy.label : 'restricted';
}

interface InboxMessages {
	selectedEmail: Email | null;
	threadEmails: readonly Email[];
	emails: readonly Email[];
}

// A nudge can refer to a different message than the current selection.
export function composeSource(id: string, inbox: InboxMessages): Email | undefined {
	const selected = inbox.selectedEmail?.id === id ? inbox.selectedEmail : undefined;
	const source = selected ?? inbox.threadEmails.find((item) => item.id === id) ?? inbox.emails.find((item) => item.id === id);
	return source && threadContext(threadContext(source, inbox.threadEmails), inbox.emails);
}

export function withReplySensitivity(opts: ComposeOpts, inbox: InboxMessages): ComposeOpts {
	const source = opts.replyTo && composeSource(opts.replyTo, inbox);
	if (!source) return opts;
	const policy = messagePolicy(source);
	// A newly authored reply can be sent without copying the restricted body.
	if (isCiphertext(source) || policy.kind === 'enforceable') return { ...opts, omitReplyQuote: true };
	return { ...opts, sensitivity: opts.sensitivity ?? policy.label };
}

// Setjoin has no protected submission transport. Even a complete set of
// explicit grants cannot authorize the ordinary EmailSubmission/set path.
export function submissionRefusal(
	policy: SensitivityPolicy,
	recipients: readonly { email: string }[],
	grants?: ReadonlyMap<string, RecipientAuthorization>,
) {
	if (policy.kind === 'advisory') return null;
	const normalized = new SvelteMap<string, RecipientAuthorization>();
	for (const [address, grant] of grants ?? []) {
		const key = address.trim().toLowerCase();
		const previous = normalized.get(key);
		if (previous === 'unauthorized' || (previous === 'unknown' && grant === 'authorized')) continue;
		normalized.set(key, grant);
	}
	let authorization: RecipientAuthorization = recipients.length ? 'authorized' : 'unknown';
	for (const { email } of recipients) {
		const grant = normalized.get(email.trim().toLowerCase());
		if (grant === 'unauthorized') {
			authorization = grant;
			break;
		}
		if (grant !== 'authorized') authorization = 'unknown';
	}
	return { reason: 'unavailable' as const, authorization };
}
