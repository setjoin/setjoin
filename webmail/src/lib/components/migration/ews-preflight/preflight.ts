/** Display projection for one mailbox. The host verifies the original v2 document,
 * its report-local mailbox binding and the durable checkpoint on the server.
 * This comparison never resolves identities, grants rights or authorizes writes.
 */
export const estateSchema = 'setjoin.exchange.estate-properties/v2';

type Probe = {
	readonly status: 'complete' | 'complete_zero' | 'partial' | 'failed' | 'not_permitted';
	readonly count: number;
};

const permissions = {
	fullAccess: 'read',
	sendAs: 'send_as',
	grantSendOnBehalfTo: 'send_on_behalf'
} as const;

type Grant = (typeof permissions)[keyof typeof permissions];
type SentCopy = {
	readonly messageCopyForSentAsEnabled: boolean;
	readonly messageCopyForSendOnBehalfEnabled: boolean;
};

type Mailbox = SentCopy & {
	readonly [key in keyof typeof permissions]: Probe & { readonly items: readonly string[] };
} & {
	readonly recipientTypeDetails: string;
};

type Delegate = {
	readonly trusteeHash: string;
	readonly tenantId: number;
	readonly userId: number;
	/** Independently resolved individual, after group, inheritance and deny review. */
	readonly effective: readonly Grant[];
	readonly proposed: readonly Grant[];
};

type FenceVersion = {
	readonly tenantId: number;
	readonly runId: number;
	readonly mailboxId: number;
	readonly holderId: number;
	readonly fenceEpoch: number;
	readonly authorityEpoch: number;
	readonly checkpointSha256: string;
	readonly propertiesSha256: string;
};

type Phase = 'sourceFrozen' | 'cutover' | 'targetFrozen' | 'rolledBack';

export interface EwsPreflightSnapshot {
	readonly estate: {
		readonly schemaVersion: string;
		readonly bindingVerified: boolean;
		readonly mailboxes: Probe;
		readonly acceptedDomains: Probe;
		readonly addressBookPolicies: Probe;
		readonly mailbox: Mailbox | null;
	};
	readonly delegates: readonly Delegate[];
	readonly targetSentCopy: SentCopy | null;
	/** Pinned separately from the ewsFenceV2 progress record. */
	readonly expectedFence: FenceVersion;
	readonly persistedFence: (FenceVersion & { readonly verified: boolean; readonly phase: Phase }) | null;
}

const estateKeys = ['mailboxes', 'acceptedDomains', 'addressBookPolicies'] as const;
const permissionKeys = ['fullAccess', 'sendAs', 'grantSendOnBehalfTo'] as const;
const maxRows = 100_000;

function summarize(probe: Probe | undefined): { status: Probe['status'] | 'invalid'; count: number | null } {
	const invalid = { status: 'invalid', count: null } as const;
	if (!probe || !Number.isSafeInteger(probe.count) || probe.count < 0 || probe.count > maxRows) {
		return invalid;
	}
	const { status, count } = probe;
	switch (status) {
		case 'complete':
			return count > 0 ? { status, count } : invalid;
		case 'complete_zero':
		case 'failed':
		case 'not_permitted':
			return count === 0 ? { status, count } : invalid;
		case 'partial':
			return { status, count };
		default:
			return invalid;
	}
}

function positive(value: number) {
	return Number.isSafeInteger(value) && value > 0;
}

function digest(value: string) {
	return typeof value === 'string' && /^[0-9a-f]{64}$/.test(value) && !/^0+$/.test(value);
}

function validVersion(version: FenceVersion) {
	return version && positive(version.tenantId) && positive(version.runId)
		&& positive(version.mailboxId) && positive(version.holderId)
		&& positive(version.fenceEpoch) && positive(version.authorityEpoch)
		&& digest(version.checkpointSha256) && digest(version.propertiesSha256);
}

function fenceStatus(
	{ expectedFence: pin, persistedFence: saved }: EwsPreflightSnapshot
): Phase | 'missing' | 'unverified' | 'mismatch' {
	if (saved == null) return 'missing';
	if (saved.verified !== true || !validVersion(pin) || !validVersion(saved)) return 'unverified';
	if (saved.tenantId !== pin.tenantId || saved.runId !== pin.runId
		|| saved.mailboxId !== pin.mailboxId || saved.holderId !== pin.holderId
		|| saved.fenceEpoch !== pin.fenceEpoch || saved.authorityEpoch !== pin.authorityEpoch
		|| saved.checkpointSha256 !== pin.checkpointSha256
		|| saved.propertiesSha256 !== pin.propertiesSha256) return 'mismatch';
	switch (saved.phase) {
		case 'sourceFrozen':
		case 'cutover':
		case 'targetFrozen':
		case 'rolledBack':
			return saved.phase;
		default:
			return 'unverified';
	}
}

function exactGrants(actual: readonly Grant[], expected: Set<Grant>) {
	return Array.isArray(actual) && actual.length === expected.size
		&& [...expected].every((right) => actual.includes(right));
}

// V025 decouples send modes. FullAccess maps only to read, never to calendar responses.
function checkDelegates(mailbox: Mailbox, delegates: readonly Delegate[], scope: FenceVersion) {
	const rights = new Map<string, Set<Grant>>();
	for (const key of permissionKeys) {
		const { count, items } = mailbox[key];
		if (!Array.isArray(items) || items.length !== count) return 'invalidRows';
		for (const hash of items) {
			if (!digest(hash)) return 'invalidRows';
			const grants = rights.get(hash) ?? new Set<Grant>();
			if (grants.has(permissions[key])) return 'invalidRows';
			grants.add(permissions[key]);
			rights.set(hash, grants);
		}
	}
	if (!Array.isArray(delegates) || delegates.length !== rights.size) return 'unresolved';
	const users = new Set<number>();
	for (const delegate of delegates) {
		if (!delegate || delegate.tenantId !== scope.tenantId || !positive(delegate.userId)
			|| delegate.userId === scope.holderId || users.has(delegate.userId)) return 'unresolved';
		const expected = rights.get(delegate.trusteeHash);
		if (!expected) return 'unresolved';
		if (!exactGrants(delegate.effective, expected) || !exactGrants(delegate.proposed, expected)) {
			return 'rightsMismatch';
		}
		users.add(delegate.userId);
		rights.delete(delegate.trusteeHash);
	}
	return 'matched';
}

function matchesCopy(source: Mailbox, target: SentCopy | null) {
	return typeof source.messageCopyForSentAsEnabled === 'boolean'
		&& typeof source.messageCopyForSendOnBehalfEnabled === 'boolean'
		&& source.messageCopyForSentAsEnabled === target?.messageCopyForSentAsEnabled
		&& source.messageCopyForSendOnBehalfEnabled === target?.messageCopyForSendOnBehalfEnabled;
}

export function validateEwsPreflight(snapshot: EwsPreflightSnapshot) {
	const { estate, expectedFence, persistedFence, targetSentCopy, delegates } = snapshot;
	const mailbox = estate?.mailbox;
	const probes = [
		...estateKeys.map((key) => ({ key, ...summarize(estate?.[key]) })),
		...permissionKeys.map((key) => ({ key, ...summarize(mailbox?.[key]) }))
	];
	const complete = probes.every(({ status }) => status === 'complete' || status === 'complete_zero');
	const bound = estate?.schemaVersion === estateSchema && estate.bindingVerified === true
		&& estate.mailboxes?.status !== 'complete_zero' && validVersion(expectedFence);
	const owner = mailbox?.recipientTypeDetails === 'UserMailbox' || mailbox?.recipientTypeDetails === 'LinkedMailbox';
	const guard = !mailbox || !bound ? 'unbound'
		: !owner ? 'unsupported'
		: !complete ? 'incomplete'
		: checkDelegates(mailbox, delegates, expectedFence);
	const copyMatches = !!mailbox && matchesCopy(mailbox, targetSentCopy);
	const fence = fenceStatus(snapshot);
	const current = fence !== 'missing' && fence !== 'unverified' && fence !== 'mismatch';
	return {
		probes, guard, copyMatches, fence,
		fenceEpoch: current ? persistedFence?.fenceEpoch : undefined,
		authorityEpoch: current ? persistedFence?.authorityEpoch : undefined,
		readyForReview: guard === 'matched' && copyMatches && fence === 'sourceFrozen'
	} as const;
}
