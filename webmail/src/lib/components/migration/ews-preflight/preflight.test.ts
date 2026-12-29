import { describe, expect, it } from 'vitest';
import { validateEwsPreflight, type EwsPreflightSnapshot } from './preflight';
import { snapshot } from './preflight.fixture';

const { estate, delegates: [reader, sender], persistedFence, targetSentCopy } = snapshot;
const { mailbox } = estate;

function check(changes: Partial<EwsPreflightSnapshot>) {
	return validateEwsPreflight({ ...snapshot, ...changes });
}

describe('Source estate collector v2', () => {
	it('distinguishes a confirmed empty probe from a partial result with no rows', () => {
		expect(check({}).probes).toContainEqual({
			key: 'addressBookPolicies', status: 'complete_zero', count: 0
		});
		const result = check({ estate: { ...estate, addressBookPolicies: { status: 'partial', count: 0 } } });
		expect(result.probes).toContainEqual({ key: 'addressBookPolicies', status: 'partial', count: 0 });
		expect(result.readyForReview).toBe(false);
	});

	it.each(['partial', 'failed', 'not_permitted'] as const)('blocks %s evidence across all probes', (status) => {
		const probe = { status, count: 0 };
		for (const key of ['mailboxes', 'acceptedDomains', 'addressBookPolicies'] as const) {
			expect(check({ estate: { ...estate, [key]: probe } }).readyForReview).toBe(false);
		}
		for (const key of ['fullAccess', 'sendAs', 'grantSendOnBehalfTo'] as const) {
			const incomplete = { ...mailbox, [key]: { ...probe, items: [] } };
			expect(check({ estate: { ...estate, mailbox: incomplete } }).guard).toBe('incomplete');
		}
	});

	it.each([0, -1, 0.5, NaN, Infinity, 100_001])('rejects invalid complete count %s', (count) => {
		const result = check({ estate: { ...estate, acceptedDomains: { status: 'complete', count } } });
		expect(result.probes).toContainEqual({ key: 'acceptedDomains', status: 'invalid', count: null });
		expect(result.readyForReview).toBe(false);
	});

	it('requires a selected mailbox in a verified v2 report', () => {
		for (const change of [
			{ schemaVersion: 'v1' }, { bindingVerified: false }, { mailbox: null },
			{ mailboxes: { status: 'complete_zero', count: 0 } }
		] as const) {
			expect(check({ estate: { ...estate, ...change } }).guard).toBe('unbound');
		}
	});

	it('rejects duplicate, malformed and miscounted trustee rows', () => {
		for (const items of [[reader.trusteeHash, reader.trusteeHash], ['invalid'], []]) {
			const fullAccess = { ...mailbox.fullAccess, items, count: items.length || 1 };
			expect(check({ estate: { ...estate, mailbox: { ...mailbox, fullAccess } } }).guard).toBe('invalidRows');
		}
	});
});

describe('Non-escalating delegate review', () => {
	it('accepts read-only FullAccess and an independent send-only delegate', () => {
		expect(check({})).toMatchObject({ guard: 'matched', readyForReview: true });
	});

	it('blocks a placeholder trustee hash even when the delegate mapping agrees', () => {
		const trusteeHash = '0'.repeat(64);
		const fullAccess = { ...mailbox.fullAccess, items: [trusteeHash] };
		expect(check({
			estate: { ...estate, mailbox: { ...mailbox, fullAccess } },
			delegates: [{ ...reader, trusteeHash }, sender]
		})).toMatchObject({ guard: 'invalidRows', readyForReview: false });
	});

	it('combines explicit grants for a single trustee independent of order', () => {
		const linked = {
			...mailbox, recipientTypeDetails: 'LinkedMailbox', grantSendOnBehalfTo: mailbox.sendAs
		};
		const result = check({
			estate: { ...estate, mailbox: linked },
			delegates: [reader, {
				...sender, effective: ['send_as', 'send_on_behalf'], proposed: ['send_on_behalf', 'send_as']
			}]
		});
		expect(result.readyForReview).toBe(true);
	});

	it.each(['SharedMailbox', 'RoomMailbox', 'TeamMailbox', 'unknown'])('blocks %s owner grants', (recipientTypeDetails) => {
		const result = check({ estate: { ...estate, mailbox: { ...mailbox, recipientTypeDetails } } });
		expect(result).toMatchObject({ guard: 'unsupported', readyForReview: false });
	});

	it('rejects unresolved, duplicate, cross-tenant and owner mappings', () => {
		for (const delegates of [
			[reader], [reader, sender, reader], [reader, { ...sender, userId: reader.userId }],
			[reader, { ...sender, trusteeHash: reader.trusteeHash }], [reader, { ...sender, tenantId: 1 }],
			[reader, { ...sender, userId: persistedFence.holderId }], [reader, { ...sender, userId: 0 }]
		]) {
			expect(check({ delegates }).guard).toBe('unresolved');
		}
	});

	it('rejects added, swapped, withheld and duplicate rights for either comparison', () => {
		for (const field of ['effective', 'proposed'] as const) {
			for (const rights of [['read', 'send_as'], ['send_on_behalf'], [], ['send_as', 'send_as']] as const) {
				expect(check({ delegates: [reader, { ...sender, [field]: rights }] }).guard).toBe('rightsMismatch');
			}
			expect(check({ delegates: [{ ...reader, [field]: ['read', 'send_as'] }, sender] }).guard)
				.toBe('rightsMismatch');
		}
	});

	it('checks both Sent Items settings without assuming target defaults', () => {
		for (const target of [
			null, { ...targetSentCopy, messageCopyForSentAsEnabled: true },
			{ ...targetSentCopy, messageCopyForSendOnBehalfEnabled: false }
		]) {
			expect(check({ targetSentCopy: target })).toMatchObject({ copyMatches: false, readyForReview: false });
		}
	});
});

describe('Persisted write fence', () => {
	it('never assumes a missing or unverified record is a fresh run', () => {
		expect(check({ persistedFence: null })).toMatchObject({ fence: 'missing', readyForReview: false });
		expect(check({ persistedFence: { ...persistedFence, verified: false } }))
			.toMatchObject({ fence: 'unverified', readyForReview: false });
	});

	it('compares all scope fields, both epochs and same-epoch digests', () => {
		for (const delta of [
			{ tenantId: 1 }, { runId: 1 }, { mailboxId: 1 }, { holderId: 1 },
			{ fenceEpoch: 11 }, { authorityEpoch: 5 },
			{ checkpointSha256: 'e'.repeat(64) }, { propertiesSha256: 'f'.repeat(64) }
		]) {
			expect(check({ persistedFence: { ...persistedFence, ...delta } }))
				.toMatchObject({ fence: 'mismatch', readyForReview: false, fenceEpoch: undefined });
		}
	});

	it('requires valid durable versions even when both inputs match', () => {
		for (const delta of [{ fenceEpoch: 0 }, { runId: Number.MAX_SAFE_INTEGER + 1 }, { checkpointSha256: '' }]) {
			const invalid = { ...persistedFence, ...delta };
			expect(check({ expectedFence: invalid, persistedFence: invalid }).fence).toBe('unverified');
		}
	});

	it.each(['checkpointSha256', 'propertiesSha256'] as const)('blocks matching placeholder %s values', key => {
		const invalid = { ...persistedFence, [key]: '0'.repeat(64) };
		expect(check({ expectedFence: invalid, persistedFence: invalid }))
			.toMatchObject({ fence: 'unverified', readyForReview: false, fenceEpoch: undefined, authorityEpoch: undefined });
	});

	it.each(['cutover', 'targetFrozen', 'rolledBack'] as const)('shows %s without allowing freeze review', (phase) => {
		expect(check({ persistedFence: { ...persistedFence, phase } }))
			.toMatchObject({ fence: phase, readyForReview: false });
	});
});
