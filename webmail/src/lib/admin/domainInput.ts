// Input rules shared by the admin Domains form and the DNS/TLS policy editor.
//
// Domain names mirror the server's canonical form (`domains.rs::canonical` +
// `http-wire::input::domain`): trim, lowercase, at least one dot, ASCII labels
// no longer than 63 characters, and an alphabetic (or punycode) TLD. Outbound
// TLS policy entries are matched case-insensitively by the delivery worker, so
// the editor normalizes them and treats a trailing root dot as the same name.

export type DomainNameProblem = '' | 'required' | 'invalid';
export type MessageBytesProblem = '' | 'required' | 'invalid';

const DOMAIN_LABEL_RE = /^[a-z0-9-]+$/;
const ASCII_TLD_RE = /^[a-z]{2,}$/;
const PUNYCODE_TLD_RE = /^xn--[a-z0-9][a-z0-9-]*[a-z]$/;

export function canonicalDomainName(raw: string): string {
	return raw.trim().toLowerCase();
}

export function isValidDomainName(raw: string): boolean {
	const name = canonicalDomainName(raw);
	if (!name || name.length > 253 || !name.includes('.')) return false;
	const labels = name.split('.');
	for (const label of labels) {
		if (
			!label ||
			label.length > 63 ||
			label.startsWith('-') ||
			label.endsWith('-') ||
			!DOMAIN_LABEL_RE.test(label)
		) {
			return false;
		}
	}
	const tld = labels[labels.length - 1];
	return ASCII_TLD_RE.test(tld) || PUNYCODE_TLD_RE.test(tld);
}

export function domainNameProblem(raw: string): DomainNameProblem {
	if (!raw.trim()) return 'required';
	return isValidDomainName(raw) ? '' : 'invalid';
}

/** Same identity the delivery worker resolves: case-insensitive, no trailing root dot. */
export function normalizePolicyDomain(raw: string): string {
	// Trim and strip trailing root dots repeatedly so ambiguous forms such as
	// "Secure.Example ." and "secure.example. " converge on the same canonical
	// identity used for validation, duplicate/conflict checks, and submission.
	let value = raw.trim().toLowerCase();
	for (;;) {
		const next = value.replace(/\.+$/, '').trim();
		if (next === value) return value;
		value = next;
	}
}

export function parseMessageBytes(raw: string): { bytes: number | null; problem: MessageBytesProblem } {
	const trimmed = raw.trim();
	if (!trimmed) return { bytes: null, problem: 'required' };
	if (!/^[0-9]+$/.test(trimmed)) return { bytes: null, problem: 'invalid' };
	const bytes = Number(trimmed);
	if (!Number.isSafeInteger(bytes) || bytes <= 0) return { bytes: null, problem: 'invalid' };
	return { bytes, problem: '' };
}

/** Show the exact persisted byte count; shorten to MiB only when it is exact. */
export function formatByteSize(bytes: number): string {
	const value = Number.isFinite(bytes) ? Math.trunc(bytes) : 0;
	const grouped = String(value).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
	const exact = `${grouped} bytes`;
	if (value > 0 && value % 1048576 === 0) return `${exact} (${value / 1048576} MiB)`;
	return exact;
}

/** Read the HTTP status attached by `httpRequest` without trusting arbitrary error shapes. */
export function errorStatus(err: unknown): number | undefined {
	if (!err || typeof err !== 'object' || !('status' in err)) return undefined;
	const status = (err as { status?: unknown }).status;
	return typeof status === 'number' ? status : undefined;
}

const SERVER_DOMAIN_NAME_REJECTION_RE =
	/^(?:domain (?:name is required|is required|must not be empty|must contain at least one dot|contains control character|exceeds 253 characters|label )|invalid domain suffix)/i;

/** Recognize only the backend's domain-name validation reasons, not every 400. */
export function isDomainNameRejection(message: string): boolean {
	return SERVER_DOMAIN_NAME_REJECTION_RE.test(message.trim());
}
