import { describe, expect, it } from 'vitest';
import { copy } from './copy';
import { platformSnapshot, recoveryPoint, restoreProof } from './recoveryStatus';

const set = {
	status: 'verified',
	recoverySetId: '11111111-1111-4111-8111-111111111111',
	manifestDigest: 'a'.repeat(64),
	createdAt: '2026-03-01T12:00:00Z',
	expiresAt: '2026-03-02T12:00:00Z'
};
const rehearsal = {
	proofId: '22222222-2222-4222-8222-222222222222',
	recoverySetId: set.recoverySetId,
	targetId: 'isolated-rehearsal',
	provedAt: '2026-03-01T14:00:00.000000+00:00'
};
const createdAt = Date.parse(set.createdAt);
const expiresAt = Date.parse(set.expiresAt);
const provedAt = Date.parse(rehearsal.provedAt);
const pointText = JSON.stringify(set);
const proofText = JSON.stringify(rehearsal);

describe('application recovery point', () => {
	it('does not promote a backup job or a proof to a verified recovery point', () => {
		expect(recoveryPoint('  ', provedAt)).toEqual({ status: 'missing' });
		for (const text of ['{', 'null', '[]', proofText, '{"status":"completed"}', '{"status":"verified"}']) {
			expect(recoveryPoint(text, provedAt)).toEqual({ status: 'invalid' });
		}
	});

	it('rejects conflicting receipt fields even when an escaped key aliases a later field', () => {
		const conflictingStatus = pointText.replace('{', '{"status":"failed",');
		expect(recoveryPoint(conflictingStatus, provedAt)).toEqual({ status: 'invalid' });
		const point = recoveryPoint(pointText, provedAt);
		const conflictingSet = proofText.replace('{', '{"recoverySet\\u0049d":"' + rehearsal.proofId + '",');
		expect(restoreProof(conflictingSet, point, provedAt)).toEqual({ status: 'invalid' });
	});

	it('accepts create output without a fresh flag and keeps restore unproven', () => {
		const point = recoveryPoint(pointText, createdAt);
		expect(point).toEqual({ status: 'created', id: set.recoverySetId, createdAt, expiresAt });
		expect(restoreProof('', point, createdAt)).toEqual({ status: 'unproven' });
		expect(restoreProof(pointText, point, createdAt)).toEqual({ status: 'invalid' });
	});

	it('rechecks the inclusive 24-hour boundary even for a previously fresh verification', () => {
		const text = JSON.stringify({ ...set, fresh: true });
		expect(recoveryPoint(text, expiresAt - 1).status).toBe('created');
		expect(recoveryPoint(text, expiresAt)).toEqual({
			status: 'stale', id: set.recoverySetId, createdAt, expiresAt
		});
		expect(recoveryPoint(text, expiresAt + 1).status).toBe('stale');
	});

	it('honors earlier expiry and explicit negative freshness', () => {
		const shorter = JSON.stringify({ ...set, expiresAt: '2026-03-01T14:00:00Z' });
		expect(recoveryPoint(shorter, provedAt - 1).status).toBe('created');
		expect(recoveryPoint(shorter, provedAt).status).toBe('stale');
		expect(recoveryPoint(JSON.stringify({ ...set, fresh: false }), provedAt).status).toBe('stale');
	});

	it('rejects impossible dates, unverified results, partial sets and contradictory evidence', () => {
		for (const change of [
			{ status: 'completed' }, { status: 'failed' }, { fresh: 'true' },
			{ manifestDigest: 'a'.repeat(63) }, { recoverySetId: '' },
			{ createdAt: '2026-02-29T12:00:00Z', expiresAt: '2026-03-01T13:00:00Z' },
			{ createdAt: '2026-03-01T12:00:00' }, { expiresAt: set.createdAt },
			{ expiresAt: '2026-03-02T12:00:00.001Z' }, { restoreProven: true }
		]) {
			expect(recoveryPoint(JSON.stringify({ ...set, ...change }), provedAt)).toEqual({ status: 'invalid' });
		}
		expect(recoveryPoint(pointText, createdAt - 1).status).toBe('invalid');
		expect(recoveryPoint(pointText, Number.NaN).status).toBe('invalid');
	});
});

describe('isolated restore proof', () => {
	it('keeps matching proof when the recovery point becomes stale', () => {
		const stale = recoveryPoint(pointText, expiresAt);
		expect(restoreProof(proofText, stale, expiresAt)).toEqual({ status: 'proven', provedAt });
		expect(stale.status).toBe('stale');
	});

	it('requires a matching verified set and a separate acknowledgement', () => {
		const point = recoveryPoint(pointText, provedAt);
		expect(restoreProof(proofText, recoveryPoint('', provedAt), provedAt).status).toBe('unmatched');
		const other = JSON.stringify({ ...rehearsal, recoverySetId: rehearsal.proofId });
		expect(restoreProof(other, point, provedAt).status).toBe('unmatched');
		for (const change of [
			{ proofId: '' }, { targetId: ' ' }, { provedAt: 'yesterday' },
			{ provedAt: '2026-03-01T11:59:59Z' }, { checks: { isolated: false } },
			{ status: 'failed' }
		]) {
			expect(restoreProof(JSON.stringify({ ...rehearsal, ...change }), point, provedAt).status).toBe('invalid');
		}
		expect(restoreProof(proofText, point, provedAt - 1).status).toBe('invalid');
	});

	it('warns only when the rehearsal is older than 90 days', () => {
		const boundary = Date.parse('2026-05-30T14:00:00Z');
		const point = recoveryPoint(pointText, boundary);
		expect(restoreProof(proofText, point, boundary).status).toBe('proven');
		expect(restoreProof(proofText, point, boundary + 1)).toEqual({ status: 'outdated', provedAt });
	});
});

describe('external platform snapshots', () => {
	const identity = { provider: 'VMware', snapshotId: 'snapshot-a' };
	const verification = { ...identity, verified: true };

	it('requires both identifiers and never trusts operator claims of verification', () => {
		expect(platformSnapshot({ provider: '', snapshotId: ' ' })).toBe('missing');
		expect(platformSnapshot({ ...identity, snapshotId: ' ' })).toBe('incomplete');
		expect(platformSnapshot(verification)).toBe('attestationOnly');
		expect(platformSnapshot(identity, { ...verification, verified: false })).toBe('attestationOnly');
	});

	it('only accepts provider verification of this exact snapshot and never substitutes it for a set', () => {
		expect(platformSnapshot(identity, { ...verification, snapshotId: 'snapshot-b' })).toBe('attestationOnly');
		expect(platformSnapshot(identity, { ...verification, provider: 'Proxmox' })).toBe('attestationOnly');
		expect(platformSnapshot(identity, verification)).toBe('providerVerified');
		const text = JSON.stringify(verification);
		const point = recoveryPoint(text, provedAt);
		expect(point.status).toBe('invalid');
		expect(restoreProof(text, point, provedAt).status).toBe('invalid');
	});
});

describe('operator language', () => {
	it('keeps the evidence labels distinct and states the upgrade limit in every language', () => {
		for (const labels of Object.values(copy)) {
			expect(labels.point.created).not.toBe(labels.restore.proven);
			expect(labels.restore.unproven).not.toBe(labels.restore.proven);
			expect(labels.snapshot.attestationOnly).not.toBe(labels.snapshot.providerVerified);
			expect(labels.upgrade.stale).toContain('24');
		}
		expect(copy.zh.upgrade.stale).toContain('您');
		expect(copy.de.upgrade.stale).toContain('Sie');
	});
});
