import { isValidDomainName } from '$lib/admin/domainInput';

/** Current server projection for one channel. The caller clears it during refresh. */
export interface ChannelBoundary {
	readonly channelId: number;
	readonly state: 'internal' | 'shared' | 'unknown' | 'revoked';
	readonly externalDomains: readonly string[];
	/** Effective permissions include any required outbound consent. */
	readonly canSendMessage?: boolean;
	readonly canShareFile?: boolean;
}

function blocked(state: 'unknown' | 'revoked') {
	return { state, externalDomains: [], canSendMessage: false, canShareFile: false } as const;
}

/** Presentation only. Neither a domain nor an empty roster establishes access. */
export function federationBoundary(channelId: number, snapshot?: ChannelBoundary | null) {
	if (!Number.isSafeInteger(channelId) || channelId <= 0 || snapshot?.channelId !== channelId) {
		return blocked('unknown');
	}
	const { state, externalDomains } = snapshot;
	if (state === 'revoked') return blocked('revoked');
	if (state !== 'internal' && state !== 'shared') return blocked('unknown');
	if (!Array.isArray(externalDomains) || (state === 'shared') !== (externalDomains.length > 0)) {
		return blocked('unknown');
	}

	const domains = new Set<string>();
	for (const domain of externalDomains) {
		if (typeof domain !== 'string' || /[^a-zA-Z0-9.-]/.test(domain) || !isValidDomainName(domain)) {
			return blocked('unknown');
		}
		domains.add(domain.toLowerCase());
	}
	return {
		state,
		externalDomains: [...domains],
		canSendMessage: snapshot.canSendMessage === true,
		canShareFile: snapshot.canShareFile === true,
	} as const;
}
