export const scopes = ['internal', 'external', 'global'] as const;
export const failureModes = ['failClosed', 'defer'] as const;

export interface Policy {
	scope: (typeof scopes)[number];
	group: string;
	target: string;
	alternate: string;
	mode: (typeof failureModes)[number];
	warning: string;
	critical: string;
}

// Example inputs only. No assumption about the tenant's active policy or queue.
export const example: Readonly<Policy> = Object.freeze({
	scope: 'internal',
	group: '',
	target: 'journal@example.org',
	alternate: 'recovery@example.org',
	mode: 'failClosed',
	warning: '10',
	critical: '50'
});

// Match the bare ASCII mailbox syntax in journal_wrap_policy. Only the server
// can verify tenant, mailbox identity and exclusion of all envelope participants.
export function validTarget(address: string): boolean {
	if (typeof address !== 'string' || address.length > 254) return false;
	const [local, domain, extra] = address.split('@');
	if (!local || local.length > 64 || !domain || extra !== undefined) return false;
	if (!local.split('.').every(atom => /^[a-zA-Z0-9!#$%&'*+/=?^_`{|}~-]+$/.test(atom))) return false;
	const labels = domain.split('.');
	if (labels.length < 2 || !labels.every(label =>
		label.length <= 63 && /^[a-zA-Z0-9-]+$/.test(label)
		&& !label.startsWith('-') && !label.endsWith('-')
	)) return false;
	if (/^(?:[0-9]+|0x[0-9a-f]*)$/i.test(labels[labels.length - 1])) return false;
	try {
		// An IDNA dot forces URL parsers with an ASCII fast path to validate xn-- labels.
		const canonical = new URL('https://' + domain.replace('.', '\u3002')).hostname;
		return canonical === domain.toLowerCase();
	} catch {
		return false;
	}
}

function count(value: string): number | null {
	if (typeof value !== 'string' || !/^(0|[1-9][0-9]*)$/.test(value)) return null;
	const parsed = Number(value);
	return Number.isSafeInteger(parsed) ? parsed : null;
}

function queueStatus(depth: string, warning: string, critical: string) {
	const size = count(depth);
	const low = count(warning);
	const high = count(critical);
	const invalidLimits = low === null || high === null || low < 1 || high <= low;
	const level: 'unknown' | 'critical' | 'warning' | 'below' = size === null || invalidLimits ? 'unknown'
		: size >= high ? 'critical' : size >= low ? 'warning' : 'below';
	return { level, invalidLimits, invalidDepth: size === null } as const;
}

function validGroup(group: string): boolean {
	// A blank filter includes all participants. Preserve positive i64 IDs as text.
	return group === '' || (typeof group === 'string' && /^[1-9][0-9]{0,18}$/.test(group)
		&& (group.length < 19 || group <= '9223372036854775807'));
}

type Change = 'scope' | 'group' | 'target' | 'alternate' | 'mode' | 'thresholds';

function widening(before: Policy, after: Policy): Change[] {
	const changes: Change[] = [];
	// Internal and external are disjoint per delivery. Switching adds new traffic too.
	if (before.scope !== 'global' && before.scope !== after.scope) changes.push('scope');
	if (before.group && before.group !== after.group) changes.push('group');
	if (before.target.toLowerCase() !== after.target.toLowerCase()) changes.push('target');
	if (before.alternate.toLowerCase() !== after.alternate.toLowerCase()) changes.push('alternate');
	if (before.mode === 'failClosed' && after.mode === 'defer') changes.push('mode');
	if (Number(after.warning) > Number(before.warning) || Number(after.critical) > Number(before.critical)) {
		changes.push('thresholds');
	}
	return changes;
}

export function reviewPolicy(before: Policy, draft: Policy, depth: string) {
	const policy = Object.freeze({ ...draft });
	const { target, alternate, scope, group, mode, warning, critical } = policy;
	const queue = queueStatus(depth, warning, critical);
	const targetValid = validTarget(target);
	const alternateValid = validTarget(alternate);
	const errors = Object.freeze({
		scope: !scopes.includes(scope),
		group: !validGroup(group),
		target: !targetValid,
		alternate: !alternateValid,
		duplicate: targetValid && alternateValid && target.toLowerCase() === alternate.toLowerCase(),
		mode: !failureModes.includes(mode),
		depth: queue.invalidDepth,
		thresholds: queue.invalidLimits
	});
	const invalid = Object.values(errors).some(Boolean);
	const changed = (Object.keys(example) as (keyof Policy)[]).some(key => before[key] !== policy[key]);
	const reasons = Object.freeze(invalid ? [] : widening(before, policy));
	return Object.freeze({
		policy, errors, changed, queue: queue.level, reasons,
		delivery: invalid ? 'blocked' as const : mode
	});
}

export type Review = ReturnType<typeof reviewPolicy>;

// Consent is tied to this exact immutable review, including its baseline.
// A new review (even after reverting an edit) cannot reuse earlier consent.
export function previewPolicy(review: Review, confirmed?: Review): Readonly<Policy> | null {
	if (!review.changed || review.delivery === 'blocked') return null;
	if (review.reasons.length > 0 && confirmed !== review) return null;
	return review.policy;
}
