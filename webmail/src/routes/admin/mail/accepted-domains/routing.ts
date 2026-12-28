import { canonicalDomainName, isValidDomainName } from '$lib/admin/domainInput';

export const modes = ['Authoritative', 'InternalRelay', 'ExternalRelay'] as const;
export type Mode = (typeof modes)[number];
export type Phase = 'before' | 'after';

export interface PhaseInput {
	mode: string;
	host: string;
}

export interface Draft {
	domains: string;
	before: PhaseInput;
	after: PhaseInput;
}

export type Problem =
	| 'invalidDomain' | 'duplicateDomain' | 'missingMode'
	| 'invalidHost' | 'selfRelay' | 'unexpectedHost';

export const scenarios = ['local', 'nonLocal', 'lookupFailed', 'outside'] as const;
export type Scenario = (typeof scenarios)[number];
export type Delivery = 'deliver' | 'relay' | 'reject' | 'block';

// Only a definitive negative local lookup permits internal relay.
// External relay bypasses local lookup entirely.
const routes = {
	Authoritative: { local: 'deliver', nonLocal: 'reject', lookupFailed: 'block', outside: 'reject' },
	InternalRelay: { local: 'deliver', nonLocal: 'relay', lookupFailed: 'block', outside: 'reject' },
	ExternalRelay: { local: 'relay', nonLocal: 'relay', lookupFailed: 'relay', outside: 'reject' }
} as const satisfies Record<Mode, Record<Scenario, Delivery>>;

type Policy =
	| { mode: 'Authoritative'; host: null }
	| { mode: 'InternalRelay' | 'ExternalRelay'; host: string };

type PhasePreview = Policy & { delivery: Readonly<Record<Scenario, Delivery>> };

type Invalid = {
	status: 'invalid';
	field: 'domains' | Phase;
	problem: Problem;
	line?: number;
};

type Preview =
	| Invalid
	| { status: 'confirmationRequired' }
	| { status: 'ready'; domains: string[]; before: PhasePreview; after: PhasePreview; changed: boolean };

function hostname(raw: string): string | null {
	// Check before case folding so non-ASCII characters cannot become ASCII labels.
	if (typeof raw !== 'string' || !/^ *[A-Za-z0-9.-]+ *$/.test(raw) || !isValidDomainName(raw)) {
		return null;
	}
	const name = canonicalDomainName(raw);
	if (!name.split('.').some((label) => label.startsWith('xn--'))) return name;
	// An equivalent IDNA dot forces local IDNA validation even in URL parsers
	// that skip decoding xn-- labels on their ASCII fast path.
	try {
		const idna = name.replace('.', '\u3002');
		return new URL(`https://${idna}`).hostname === name ? name : null;
	} catch {
		return null;
	}
}

function policy(input: PhaseInput, field: Phase, domains: Set<string>): Policy | Invalid {
	switch (input.mode) {
		case 'Authoritative':
			if (input.host !== '') return { status: 'invalid', field, problem: 'unexpectedHost' };
			return { mode: input.mode, host: null };
		case 'InternalRelay':
		case 'ExternalRelay': {
			const host = hostname(input.host);
			if (!host) return { status: 'invalid', field, problem: 'invalidHost' };
			if (domains.has(host)) return { status: 'invalid', field, problem: 'selfRelay' };
			return { mode: input.mode, host };
		}
		default:
			return { status: 'invalid', field, problem: 'missingMode' };
	}
}

export function previewRouting(draft: Draft, confirmed = false): Preview {
	const domains = new Set<string>();
	// A final line ending terminates the last name. Blank records are invalid.
	const lines = draft.domains.replace(/\r?\n$/, '').split(/\r?\n/);
	for (const [index, raw] of lines.entries()) {
		const name = hostname(raw);
		if (!name || domains.has(name)) {
			return {
				status: 'invalid', field: 'domains', line: index + 1,
				problem: name ? 'duplicateDomain' : 'invalidDomain'
			};
		}
		domains.add(name);
	}

	const before = policy(draft.before, 'before', domains);
	if ('status' in before) return before;
	const after = policy(draft.after, 'after', domains);
	if ('status' in after) return after;
	const changed = before.mode !== after.mode || before.host !== after.host;
	if (changed && confirmed !== true) return { status: 'confirmationRequired' };
	return {
		status: 'ready', domains: [...domains], changed,
		before: { ...before, delivery: { ...routes[before.mode] } },
		after: { ...after, delivery: { ...routes[after.mode] } }
	};
}
