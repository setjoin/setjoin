/** EX13-06 mailbox values, after directory decoding (including IMCEAEX). */
export const schemes = ['SMTP', 'smtp', 'X500', 'SIP'] as const;
export type ProxyScheme = (typeof schemes)[number];
export interface ProxyAddress {
	scheme: ProxyScheme;
	value: string;
}

export interface ProxyAddresses {
	readonly addresses: readonly ProxyAddress[];
	/** Additional bare LegacyExchangeDNs retained for replies to older messages. */
	readonly legacyExchangeDNs: readonly string[];
}

/** Only authorized conflict hints for other owners, including cross-tenant
 * reservations. Never pass an owner directory or infer tenancy from a domain. */
export type Conflicts = readonly ProxyAddress[] | null;

export const maxAddresses = 128;

type Issue = 'missingPrimary' | 'multiplePrimaries' | 'invalidMailbox' | 'invalidDN'
	| 'duplicate' | 'collision' | 'limit' | 'unavailable';

export type Validation =
	| { ok: false; code: Issue; index: number | null }
	| { ok: true; primarySmtp: string; addresses: readonly ProxyAddress[] };

function validMailbox(value: string): boolean {
	if (value.length > 254) return false;
	const [local, domain, extra] = value.split('@');
	if (!domain || extra !== undefined || local.length > 64 || !domain.includes('.')) return false;
	return local.split('.').every(part => /^[a-zA-Z0-9!#$%&'*+/=?^_`{|}~-]+$/.test(part))
		&& domain.split('.').every(label => /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(label));
}

function validDN(value: string): boolean {
	if (!value.startsWith('/')) return false;
	return value.slice(1).split('/').every(part => {
		const separator = part.indexOf('=');
		return separator > 0 && /^[a-zA-Z0-9]+$/.test(part.slice(0, separator))
			&& part.slice(separator + 1).trim() !== '';
	});
}

/** Match V026 and directory-sync's lookup rules. Only the outside of a DN
 * can be trimmed. Embedded spaces, colons and additional '=' are significant. */
function normalize(entry: ProxyAddress): ProxyAddress | null {
	if (!entry || !schemes.includes(entry.scheme) || typeof entry.value !== 'string'
		|| entry.value.length > 1024 || /[^ -~]/.test(entry.value)) return null;
	const { scheme, value } = entry;
	if (scheme === 'X500') {
		const dn = value.trim();
		return validDN(dn) ? { scheme, value: dn } : null;
	}
	if (!validMailbox(value) || (scheme !== 'SIP' && /^IMCEAEX-/i.test(value))) return null;
	return { scheme, value };
}

function key({ scheme, value }: ProxyAddress): string {
	return (scheme === 'X500' ? value : scheme + ':' + value).toLowerCase();
}

function failure(code: Issue, index: number | null = null): Validation {
	return { ok: false, code, index };
}

/** Preview only. Check retained names first so a duplicate points to the
 * editable row. A failed preview never returns a partial address set. */
export function validateProxyAddresses(
	{ addresses, legacyExchangeDNs }: ProxyAddresses,
	conflicts: Conflicts
): Validation {
	if (!Array.isArray(addresses) || !Array.isArray(legacyExchangeDNs)
		|| !Array.isArray(conflicts)) return failure('unavailable');
	if (addresses.length + legacyExchangeDNs.length > maxAddresses) return failure('limit');

	const reserved = new Set<string>();
	for (const entry of conflicts) {
		const address = normalize(entry);
		if (!address) return failure('unavailable');
		reserved.add(key(address));
	}

	const seen = new Set<string>();
	const retained: ProxyAddress[] = [];
	for (const value of legacyExchangeDNs) {
		const address = normalize({ scheme: 'X500', value });
		if (!address) return failure('invalidDN');
		const lookup = key(address);
		if (reserved.has(lookup)) return failure('collision');
		if (seen.has(lookup)) return failure('duplicate');
		seen.add(lookup);
		retained.push(address);
	}

	let primarySmtp: string | undefined;
	const result: ProxyAddress[] = [];
	for (const [index, entry] of addresses.entries()) {
		const address = normalize(entry);
		if (!address) return failure(entry?.scheme === 'X500' ? 'invalidDN' : 'invalidMailbox', index);
		const lookup = key(address);
		if (reserved.has(lookup)) return failure('collision', index);
		if (seen.has(lookup)) return failure('duplicate', index);
		seen.add(lookup);
		if (address.scheme === 'SMTP') {
			if (primarySmtp) return failure('multiplePrimaries', index);
			primarySmtp = address.value;
		}
		result.push(address);
	}
	if (!primarySmtp) return failure('missingPrimary');
	return { ok: true, primarySmtp, addresses: [...result, ...retained] };
}
