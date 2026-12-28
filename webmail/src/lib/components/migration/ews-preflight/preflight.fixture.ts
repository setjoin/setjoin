import type { EwsPreflightSnapshot } from './preflight';

const readHash = 'a'.repeat(64);
const sendHash = 'b'.repeat(64);
const copySettings = {
	messageCopyForSentAsEnabled: false,
	messageCopyForSendOnBehalfEnabled: true
};
const version = {
	runId: 7, tenantId: 11, mailboxId: 23, holderId: 37,
	fenceEpoch: 12, authorityEpoch: 4,
	checkpointSha256: 'c'.repeat(64), propertiesSha256: 'd'.repeat(64)
};

export const snapshot = {
	estate: {
		schemaVersion: 'setjoin.exchange.estate-properties/v2',
		bindingVerified: true,
		mailboxes: { status: 'complete', count: 1240 },
		acceptedDomains: { status: 'complete', count: 3 },
		addressBookPolicies: { status: 'complete_zero', count: 0 },
		mailbox: {
			recipientTypeDetails: 'UserMailbox',
			fullAccess: { status: 'complete', count: 1, items: [readHash] },
			sendAs: { status: 'complete', count: 1, items: [sendHash] },
			grantSendOnBehalfTo: { status: 'complete_zero', count: 0, items: [] },
			...copySettings
		}
	},
	delegates: [
		{ trusteeHash: readHash, userId: 41, tenantId: 11, effective: ['read'], proposed: ['read'] },
		{ trusteeHash: sendHash, userId: 42, tenantId: 11, effective: ['send_as'], proposed: ['send_as'] }
	],
	targetSentCopy: copySettings,
	expectedFence: version,
	persistedFence: { ...version, verified: true, phase: 'sourceFrozen' }
} as const satisfies EwsPreflightSnapshot;
