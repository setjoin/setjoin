import { describe, expect, it } from 'vitest';
import { isJournalFailurePolicy, validateJournalEvidence, type JournalEvidence } from './journalPolicy';

const digest = '0123456789abcdef'.repeat(4);
const evidence = Object.freeze({
	transportIdVerified: true, messageIdVerified: true, senderVerified: true,
	timestampVerified: true, onBehalfOfVerified: true, originalVerified: true,
	to: 0, cc: 0, bcc: 2, expanded: 1,
	reportSha256: digest, pinnedReportSha256: digest.toUpperCase()
} satisfies JournalEvidence);

describe('journal envelope evidence', () => {
	it('counts repeated blind deliveries and separates list provenance from delivery counts', () => {
		expect(validateJournalEvidence(evidence)).toEqual({
			complete: true, missing: [], digest: 'match',
			counts: [
				{ role: 'to', count: 0 }, { role: 'cc', count: 0 },
				{ role: 'bcc', count: 2 }, { role: 'expanded', count: 1 }
			]
		});
	});

	it.each([
		'transportIdVerified', 'messageIdVerified', 'senderVerified',
		'timestampVerified', 'onBehalfOfVerified', 'originalVerified'
	])('requires explicit confirmation of %s', key => {
		for (const value of [false, undefined, 1, 'true']) {
			expect(validateJournalEvidence({ ...evidence, [key]: value })).toMatchObject({
				complete: false, missing: [key], digest: 'match'
			});
		}
	});

	it('requires own fields and ignores unrelated data', () => {
		for (const value of [null, undefined, 'body', Object.assign([], evidence)]) {
			expect(validateJournalEvidence(value)).toBeNull();
		}
		const inherited = Object.setPrototypeOf({}, evidence);
		expect(validateJournalEvidence(inherited)).toMatchObject({ complete: false, digest: 'missing' });
		const extra = { ...evidence, get payload(): never { throw new Error('Unexpected read'); } };
		expect(validateJournalEvidence(extra)).toEqual(validateJournalEvidence(evidence));
		const unreadable = { ...evidence, get reportSha256(): never { throw new Error('Unavailable'); } };
		expect(validateJournalEvidence(unreadable)).toBeNull();
		expect(validateJournalEvidence({ ...evidence, cc: -0 })?.counts).toContainEqual({ role: 'cc', count: 0 });
	});

	it('distinguishes verified zero counts from missing or invalid counts', () => {
		for (const role of ['to', 'cc', 'bcc', 'expanded']) {
			for (const count of [null, undefined, '0', false, -1, 0.5, NaN, Infinity, 1001]) {
				const result = validateJournalEvidence({ ...evidence, [role]: count });
				expect(result?.missing).toEqual([role]);
				expect(result?.counts).toContainEqual({ role, count: null });
			}
		}
	});

	it('checks the combined worker limit and requires real deliveries for list expansions', () => {
		expect(validateJournalEvidence({ ...evidence, bcc: 500, expanded: 500 })?.complete).toBe(true);
		for (const counts of [
			{ bcc: 0, expanded: 0 }, { bcc: 1, expanded: 2 },
			{ bcc: 501, expanded: 500 }, { to: 998, cc: 1, bcc: 2, expanded: 0 }
		]) {
			expect(validateJournalEvidence({ ...evidence, ...counts })).toMatchObject({
				complete: false, missing: ['recipients']
			});
		}
	});
});

describe('report digest status', () => {
	it('does not infer a match from a well-formed report digest alone', () => {
		for (const [reportSha256, pinnedReportSha256, status] of [
			[null, digest, 'missing'], [digest, null, 'uncompared'], [digest, undefined, 'uncompared'],
			[digest, 'a'.repeat(64), 'mismatch'], [digest, digest.toUpperCase(), 'match']
		] as const) {
			const result = validateJournalEvidence({ ...evidence, reportSha256, pinnedReportSha256 });
			expect(result).toMatchObject({ complete: true, digest: status });
			expect(JSON.stringify(result)).not.toContain(digest);
		}
	});

	it('rejects malformed digests on either side without trimming, coercion or echoing', () => {
		for (const value of [
			'', digest.slice(1), digest + 'a', 'g'.repeat(64), digest + '\n',
			' ' + digest, digest.slice(1) + '\u202e', [digest], { toString: () => digest }
		]) {
			for (const key of ['reportSha256', 'pinnedReportSha256']) {
				expect(validateJournalEvidence({ ...evidence, [key]: value })?.digest).toBe('invalid');
			}
		}
	});
});

it('accepts only the two exact failure policies', () => {
	expect(isJournalFailurePolicy('defer')).toBe(true);
	expect(isJournalFailurePolicy('fail_closed')).toBe(true);
	for (const value of ['defer ', 'fail_Closed', 'fail_\u2066closed', 'constructor', '', null, ['defer']]) {
		expect(isJournalFailurePolicy(value)).toBe(false);
	}
});
