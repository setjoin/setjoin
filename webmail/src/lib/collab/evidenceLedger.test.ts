import { describe, expect, it } from 'vitest';
import { createEvidenceLedger, type EvidenceEntry, type EvidenceScope } from './evidenceLedger';

const scope = {
	scenario: 'SP-0',
	role: 'member',
	locale: 'zh-CN',
	version: '1.0',
	build: 'build-7',
	policyVersion: 'P1',
	flagsDigest: 'a'.repeat(64),
	digest: 'b'.repeat(64),
	expected: 'allowed'
} satisfies EvidenceScope;

const submit = {
	kind: 'submit',
	evidenceId: 1,
	actorId: 11,
	day: '2024-06-15',
	expiresOn: '2024-06-20',
	scope,
	redacted: true,
	basis: 'synthetic-run',
	actual: 'allowed'
} satisfies EvidenceEntry;

const review = {
	kind: 'review',
	evidenceId: 1,
	actorId: 22,
	day: '2024-06-16',
	digest: scope.digest,
	decision: 'accept',
	signed: true
} satisfies EvidenceEntry;

const withdraw = {
	kind: 'withdraw',
	evidenceId: 1,
	actorId: 11,
	day: '2024-06-17'
} satisfies EvidenceEntry;

const empty = createEvidenceLedger({ verifiers: [11], reviewers: [11, 22] });
const submitted = empty.append(submit);
const reviewed = submitted.append(review);

describe('SP-0 synthetic collaboration evidence', () => {
	it('keeps independent, frozen snapshots and never grants product or pilot approval', () => {
		const input = { ...submit, scope: { ...scope } };
		const first = empty.append(input);
		const second = first.append(review);
		input.scope.build = 'other';
		input.actorId = 99;
		expect(empty.entries).toEqual([]);
		expect(first.entries).toEqual([submit]);
		expect(second.entries).toEqual([submit, review]);
		const result = second.assess(scope, review.day);
		expect(result).toEqual({
			evidenceId: 1, finding: 'reviewed-match', changed: [],
			productStatus: 'unverified', pilotEligible: false
		});
		const saved = second.entries[0];
		if (saved.kind !== 'submit') throw new Error('Missing submission');
		for (const value of [second, second.entries, ...second.entries, saved.scope, result, result.changed]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
		expect(Object.isFrozen(input.scope)).toBe(false);
	});

	it('replays only events visible on the requested day and preserves withdrawal history', () => {
		const withdrawn = reviewed.append(withdraw);
		expect(withdrawn.entries).toEqual([submit, review, withdraw]);
		expect(withdrawn.assess(scope, '2024-06-14').finding).toBe('missing');
		expect(withdrawn.assess(scope, submit.day).finding).toBe('pending-review');
		expect(withdrawn.assess(scope, review.day).finding).toBe('reviewed-match');
		expect(withdrawn.assess(scope, withdraw.day).finding).toBe('withdrawn');
		expect(reviewed.assess(scope, '2024-06-19').finding).toBe('reviewed-match');
		expect(reviewed.assess(scope, submit.expiresOn).finding).toBe('expired');
		expect(() => submitted.append({ ...review, day: submit.expiresOn })).toThrow();
		expect(() => withdrawn.append(withdraw)).toThrow();
		expect(() => submitted.append(withdraw).append({ ...review, day: withdraw.day })).toThrow();
	});

	it('requires listed actors, a distinct signer, a matching digest and a unique target', () => {
		const actors = { verifiers: [11], reviewers: [22] };
		const ledger = createEvidenceLedger(actors);
		actors.verifiers.push(33);
		actors.reviewers.push(33);
		expect(() => ledger.append({ ...submit, actorId: 33 })).toThrow();
		expect(() => ledger.append(submit).append({ ...review, actorId: 33 })).toThrow();
		expect(() => submitted.append({ ...review, actorId: 11 })).toThrow();
		expect(() => submitted.append({ ...review, digest: 'c'.repeat(64) })).toThrow();
		const unsigned = { ...review };
		Reflect.deleteProperty(unsigned, 'signed');
		expect(() => submitted.append(unsigned)).toThrow();
		expect(() => reviewed.append({ ...withdraw, actorId: 22 })).toThrow();
		expect(() => empty.append(review)).toThrow();
		expect(() => submitted.append(submit)).toThrow();
		expect(() => reviewed.append(review)).toThrow();
		expect(submitted.assess(scope, review.day).finding).toBe('pending-review');
	});

	it('isolates scenarios, roles and locales even with an identical artifact digest', () => {
		for (const change of [{ scenario: 'SP-1' }, { role: 'guest' }, { locale: 'en-US' }]) {
			const other = { ...scope, ...change };
			expect(reviewed.assess(other, review.day)).toMatchObject({
				finding: 'missing', evidenceId: null, productStatus: 'unverified', pilotEligible: false
			});
			const next = reviewed.append({ ...submit, scope: other, evidenceId: 2, day: review.day });
			expect(next.assess(scope, review.day).finding).toBe('reviewed-match');
			expect(next.assess(other, review.day).finding).toBe('pending-review');
		}
	});

	it('reports exactly which bindings require a rerun without editing the old entry', () => {
		const changes: EvidenceScope = {
			...scope, version: '1.1', build: 'build-8', policyVersion: 'P2',
			flagsDigest: 'c'.repeat(64), digest: 'd'.repeat(64), expected: 'denied'
		};
		for (const key of ['version', 'build', 'policyVersion', 'flagsDigest', 'digest', 'expected'] as const) {
			const result = reviewed.assess({ ...scope, [key]: changes[key] }, review.day);
			expect(result).toMatchObject({
				finding: 'stale', changed: [key], productStatus: 'unverified', pilotEligible: false
			});
		}
		expect(reviewed.assess(changes, review.day).changed).toHaveLength(6);
		expect(reviewed.entries).toEqual([submit, review]);
	});

	it('never falls back to an earlier match or transfers its signature to a replacement', () => {
		const next = reviewed.append({
			...submit, evidenceId: 2, day: review.day, expiresOn: '2024-06-18'
		});
		expect(next.assess(scope, review.day).finding).toBe('pending-review');
		expect(next.assess(scope, '2024-06-18').finding).toBe('expired');
		const withdrawn = next.append({ ...withdraw, evidenceId: 2 });
		expect(withdrawn.assess(scope, withdraw.day)).toMatchObject({ evidenceId: 2, finding: 'withdrawn' });
	});

	it('requires a new run and its own review after a policy change', () => {
		const updated = { ...scope, policyVersion: 'P2', digest: 'c'.repeat(64) };
		const rerun = reviewed.append({ ...submit, scope: updated, day: review.day, evidenceId: 2 });
		expect(rerun.assess(updated, review.day).finding).toBe('pending-review');
		expect(() => rerun.append({ ...review, evidenceId: 2 })).toThrow();
		const signed = rerun.append({ ...review, evidenceId: 2, digest: updated.digest });
		expect(signed.assess(updated, review.day)).toMatchObject({
			finding: 'reviewed-match', evidenceId: 2, productStatus: 'unverified', pilotEligible: false
		});
		expect(signed.assess(scope, review.day).finding).toBe('stale');
	});

	it('keeps signed exceptions, observed differences and rejection distinct', () => {
		const exception = empty.append({ ...submit, basis: 'exception', actual: 'not-observed' }).append(review);
		const mismatch = empty.append({ ...submit, actual: 'denied' }).append(review);
		const rejected = submitted.append({ ...review, decision: 'reject' });
		for (const [finding, ledger] of Object.entries({ exception, mismatch, rejected })) {
			expect(ledger.assess(scope, review.day)).toMatchObject({
				finding, productStatus: 'unverified', pilotEligible: false
			});
		}
	});

	it('rejects unsupported evidence and raw detail even when labelled redacted', () => {
		const invalid = [
			{ redacted: false }, { notes: 'private' }, { basis: 'screenshot' },
			{ basis: 'installed' }, { basis: 'mock-ui' }, { actual: 'private' },
			{ scope: { ...scope, url: 'https://example.invalid' } },
			{ scope: { ...scope, scenario: 'test@example.invalid' } },
			{ scope: { ...scope, build: 'build\n7' } },
			{ scope: { ...scope, digest: 'short' } },
			{ scope: { ...scope, flagsDigest: '' } }
		];
		for (const change of invalid) {
			const input = { ...submit, ...change } as unknown as EvidenceEntry;
			expect(() => empty.append(input)).toThrow('Invalid collaboration evidence');
		}
		const annotated = { ...review, notes: 'private' };
		expect(() => submitted.append(annotated)).toThrow('Invalid collaboration evidence');
	});

	it('rejects impossible dates, empty validity windows and out-of-order appends', () => {
		expect(() => empty.append({ ...submit, day: '2024-02-30' })).toThrow();
		expect(() => empty.append({ ...submit, expiresOn: submit.day })).toThrow();
		expect(() => reviewed.append({ ...withdraw, day: submit.day })).toThrow();
		expect(() => reviewed.assess(scope, '2024-6-17')).toThrow();
	});
});
