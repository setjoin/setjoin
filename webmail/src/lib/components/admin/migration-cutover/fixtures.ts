import type { CutoverBatch, CutoverEvidence, Delivery } from './cutover';

const scope = { batchId: 'batch-7', runId: 'run-3', authorityEpoch: 2 };

export const batch: CutoverBatch = Object.freeze({
	...scope,
	sha256: 'a1'.repeat(32),
	cutoverAt: 1_800_000_000,
	rollbackUntil: 1_800_003_600
});

export const original: Delivery = {
	deliveryId: 'd1', messageId: 'm1', imageSha256: 'b2'.repeat(32)
};
export const arrival: Delivery = {
	deliveryId: 'd2', messageId: 'm2', imageSha256: 'c3'.repeat(32)
};

export const evidence: CutoverEvidence = {
	...scope,
	measuredSha256: 'A1'.repeat(32),
	phase: 'postCutover',
	inventoriesComplete: true,
	source: [original],
	target: [{ ...arrival }, { ...original }],
	delta: [arrival],
	journal: [{ deliveryId: arrival.deliveryId, imageSha256: arrival.imageSha256 }]
};
