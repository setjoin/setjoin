// Stage 0 synthetic decisions only. No server authority, provisioning or transport.
import { SvelteMap, SvelteSet } from 'svelte/reactivity';

type Channel = Readonly<{ hostDomain: string; channelId: string }>;

type IdentityGrant = Readonly<{
	subjectId: string;
	externalChat?: boolean;
	sharedChannels?: readonly Channel[];
	protocolFederation?: boolean;
}>;

type Partner = Readonly<{
	domain: string;
	identities: readonly IdentityGrant[];
	messages?: boolean;
	files?: boolean;
}>;

export type FederationPolicy = Readonly<{
	domain: string;
	/** Each policy change, including disable and re-enable, advances this revision. */
	revision: number;
	enabled?: boolean;
	partners?: readonly Partner[];
}>;

type Participant = Readonly<{
	domain: string;
	subjectId: string;
	displayName?: string;
	policyRevision: number;
}>;

export type FederationRequest = Readonly<{
	sender: Participant;
	recipient: Participant;
	route:
		| Readonly<{ kind: 'guest' | 'external-chat' | 'protocol-federation' }>
		| Readonly<{ kind: 'shared-channel' } & Channel>;
	operation: 'visibility' | 'message' | 'file';
	outboundConsent?: boolean;
}>;

type Reason =
	| 'disabled'
	| 'guest-local-only'
	| 'invalid-domain'
	| 'stale-policy'
	| 'partner-denied'
	| 'identity-denied'
	| 'route-denied'
	| 'consent-required'
	| 'content-denied'
	| 'approved';

function decision(reason: Reason) {
	return Object.freeze({ allowed: reason === 'approved', reason, createLocalAccount: false });
}

// Exact ASCII DNS names only. No wildcards, IP literals or suffix matching.
function domainKey(domain: string): string | null {
	if (typeof domain !== 'string' || domain.length > 253 || !domain.includes('.') || /[^A-Za-z0-9.-]/.test(domain)) {
		return null;
	}
	const labels = domain.split('.');
	// Browser host parsing also accepts shortened IPv4 and mixed hexadecimal components.
	if (labels.every(label => /^(?:[0-9]+|0x[0-9a-f]*)$/i.test(label))) return null;
	const valid = labels.every((label) =>
		/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(label),
	);
	return valid ? domain.toLowerCase() : null;
}

function unique<T>(rows: readonly T[], matches: (row: T) => boolean): T | undefined {
	const found = rows.filter(matches);
	return found.length === 1 ? found[0] : undefined;
}

function current(policy: FederationPolicy, participant: Participant): boolean {
	return (
		Number.isSafeInteger(policy.revision) &&
		policy.revision > 0 &&
		policy.revision === participant.policyRevision
	);
}

function permitsRoute(grant: IdentityGrant, route: FederationRequest['route']): boolean {
	switch (route.kind) {
		case 'external-chat':
			return grant.externalChat === true;
		case 'protocol-federation':
			return grant.protocolFederation === true;
		case 'shared-channel': {
			const host = domainKey(route.hostDomain);
			return host !== null && route.channelId.trim() !== '' &&
				grant.sharedChannels?.some((channel) =>
					domainKey(channel.hostDomain) === host && channel.channelId === route.channelId,
				) === true;
		}
		default:
			return false;
	}
}

/** Re-evaluate with both current snapshots for every attempt, including queued retries. */
export function evaluateFederationBoundary(
	request: FederationRequest,
	source: FederationPolicy,
	target: FederationPolicy,
) {
	if (source.enabled !== true || target.enabled !== true) return decision('disabled');
	const { sender, recipient, route, operation } = request;
	if (route.kind === 'guest') return decision('guest-local-only');
	const from = domainKey(source.domain);
	const to = domainKey(target.domain);
	if (
		!from || !to || from === to ||
		domainKey(sender.domain) !== from || domainKey(recipient.domain) !== to
	) {
		return decision('invalid-domain');
	}
	if (!current(source, sender) || !current(target, recipient)) return decision('stale-policy');

	const outbound = unique(source.partners ?? [], (p) => domainKey(p.domain) === to);
	const inbound = unique(target.partners ?? [], (p) => domainKey(p.domain) === from);
	if (!outbound || !inbound) return decision('partner-denied');

	const remote = unique(outbound.identities, (id) => id.subjectId === recipient.subjectId);
	const local = unique(inbound.identities, (id) => id.subjectId === sender.subjectId);
	if (!remote || !local || !sender.subjectId.trim() || !recipient.subjectId.trim()) {
		return decision('identity-denied');
	}
	if (route.kind === 'shared-channel') {
		const host = domainKey(route.hostDomain);
		if (host !== from && host !== to) return decision('route-denied');
	}
	if (!permitsRoute(remote, route) || !permitsRoute(local, route)) return decision('route-denied');
	if (operation === 'visibility') return decision('approved');
	if (request.outboundConsent !== true) return decision('consent-required');
	if (operation === 'message' && outbound.messages === true && inbound.messages === true) {
		return decision('approved');
	}
	if (operation === 'file' && outbound.files === true && inbound.files === true) {
		return decision('approved');
	}
	return decision('content-denied');
}

type CopyState = 'retained' | 'deleted';

export type CopyInventory = Readonly<{
	domain: string;
	copies: readonly Readonly<{ deliveryId: string; state: CopyState }>[];
}>;

function indexCopies(inventory: CopyInventory) {
	const index = new SvelteMap<string, CopyState>();
	for (const { deliveryId, state } of inventory.copies) {
		if (!deliveryId.trim() || index.has(deliveryId)) throw new Error('Ambiguous delivery ID');
		index.set(deliveryId, state);
	}
	return index;
}

/** Compare historical reports after cutoff. A missing report never proves deletion. */
export function reconcileFederationCopies(local: CopyInventory, peer: CopyInventory) {
	const localDomain = domainKey(local.domain);
	const peerDomain = domainKey(peer.domain);
	if (!localDomain || !peerDomain || localDomain === peerDomain) {
		throw new Error('Expected two distinct organization domains');
	}
	const left = indexCopies(local);
	const right = indexCopies(peer);
	const ids = new SvelteSet([...left.keys(), ...right.keys()]);
	const copies = [...ids].sort().map((deliveryId) =>
		Object.freeze({
			deliveryId,
			local: left.get(deliveryId) ?? 'unreported',
			peer: right.get(deliveryId) ?? 'unreported',
		} as const),
	);
	return Object.freeze({ localDomain, peerDomain, copies: Object.freeze(copies) });
}
