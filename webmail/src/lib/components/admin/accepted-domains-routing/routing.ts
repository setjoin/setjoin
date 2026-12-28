/** EX13-17 (#1565) candidate preview for one tenant. SMTP owns authorization, MX and TLS checks. */
export type DomainKind = 'Authoritative' | 'InternalRelay' | 'ExternalRelay';

export interface DomainRule {
	readonly pattern: string;
	readonly kind: DomainKind;
	readonly enabled: boolean;
	/** Only supply a verified binding for this destination in the same tenant. */
	readonly connectorId: number | null;
}

export interface RelayHop {
	readonly domain: string;
	readonly connectorId: number;
}

export interface RoutingProbe {
	readonly domain: string;
	/** A directory failure must never be interpreted as a miss. */
	readonly localRecipient: boolean | null;
	readonly receivedHops: number;
	readonly relayHops: number;
	readonly maxHops: number;
	readonly history: readonly RelayHop[];
}

export type RoutingResult =
	| { decision: 'local' | 'unknownRecipient' | 'notAccepted' | 'defer' }
	| { decision: 'noConnector' | 'invalidTrace' | 'hopLimit' | 'loop' }
	| { decision: 'internal' | 'external'; connectorId: number; nextHop: number };

export const MAX_HOPS = 128;

function dnsName(value: string): string | null {
	if (typeof value !== 'string' || value.length > 254) return null;
	const name = value.endsWith('.') ? value.slice(0, -1) : value;
	const labels = name.split('.');
	const last = labels[labels.length - 1];
	if (name.length > 253 || labels.length < 2 || /^(?:[0-9]+|0x[0-9a-f]*)$/i.test(last)) return null;
	for (const label of labels) {
		if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label) || /^xn--/i.test(label)) {
			return null;
		}
	}
	return name.toLowerCase();
}

// Keep disabled and duplicate matches in contention. Only a more specific rule can supersede them.
function selectRule(rules: readonly DomainRule[], domain: string): DomainRule | null {
	let best: DomainRule | null = null;
	let longest = 0;
	for (const rule of rules) {
		if (typeof rule?.pattern !== 'string') return null;
		const wildcard = rule.pattern.startsWith('*.');
		const suffix = dnsName(wildcard ? rule.pattern.slice(2) : rule.pattern);
		if (!suffix) return null;
		const matches = wildcard ? domain.endsWith('.' + suffix) : domain === suffix;
		if (!matches || suffix.length < longest) continue;
		best = suffix.length > longest ? rule : null;
		longest = suffix.length;
	}
	return best?.enabled === true ? best : null;
}

function validId(id: number | null): id is number {
	return id !== null && Number.isSafeInteger(id) && id > 0;
}

export function validateRouting(rules: readonly DomainRule[], probe: RoutingProbe): RoutingResult {
	const domain = dnsName(probe.domain);
	if (!domain) return { decision: 'notAccepted' };
	const rule = selectRule(rules, domain);
	if (!rule || !['Authoritative', 'InternalRelay', 'ExternalRelay'].includes(rule.kind)) {
		return { decision: 'notAccepted' };
	}
	if (typeof probe.localRecipient !== 'boolean') return { decision: 'defer' };
	if (rule.kind !== 'ExternalRelay' && probe.localRecipient) return { decision: 'local' };
	if (rule.kind === 'Authoritative') return { decision: 'unknownRecipient' };

	const { connectorId } = rule;
	if (!validId(connectorId)) return { decision: 'noConnector' };
	const { receivedHops, relayHops, maxHops, history } = probe;
	if (!Number.isSafeInteger(maxHops) || maxHops < 1 || maxHops > MAX_HOPS ||
		!Number.isSafeInteger(receivedHops) || receivedHops < 0 ||
		!Number.isSafeInteger(relayHops) || relayHops < 0 || !Array.isArray(probe.history)) {
		return { decision: 'invalidTrace' };
	}

	// These counters may describe the same hops. Reserve one more for this send.
	const prior = Math.max(receivedHops, relayHops, history.length);
	if (prior >= maxHops) return { decision: 'hopLimit' };

	const seen = new Set([domain + ':' + connectorId]);
	for (const hop of history) {
		const previous = dnsName(hop?.domain);
		if (!previous || !validId(hop.connectorId)) return { decision: 'invalidTrace' };
		const key = previous + ':' + hop.connectorId;
		if (seen.has(key)) return { decision: 'loop' };
		seen.add(key);
	}
	return {
		decision: rule.kind === 'InternalRelay' ? 'internal' : 'external',
		connectorId,
		nextHop: prior + 1
	};
}
