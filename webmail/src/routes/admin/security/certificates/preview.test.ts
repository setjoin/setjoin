import { describe, expect, it } from 'vitest';
import { copy } from './copy';
import { preview, reviewChain, type SampleChain } from './preview';

const now = Date.UTC(2026, 5, 1, 12);
const day = 86_400_000;
const leaf = { tenant: 7, rsaBits: 2048, expiresAt: now + 1, pinned: true };
const leafCrl = { tenant: 7, issuerPinned: true, thisUpdate: now - day, nextUpdate: now + 1 };
const sample: SampleChain = { purpose: 'signing', certificates: [leaf], leafCrl };

describe('certificate chain preview', () => {
	it('accepts the exact RSA and CRL age limits and strips tenant identifiers', () => {
		expect(reviewChain(sample, 7, now)).toStrictEqual({
			purpose: 'signing',
			status: 'clear',
			path: [{ rsaBits: 2048, expiresAt: now + 1, findings: [] }],
			crl: { window: { thisUpdate: now - day, nextUpdate: now + 1 }, findings: [] }
		});
	});

	it('keeps every finding at its chain depth, including expiry at the snapshot', () => {
		const intermediate = { ...leaf, expiresAt: now, rsaBits: 2047, pinned: false };
		const result = reviewChain({ ...sample, purpose: 'tlsServer', certificates: [leaf, intermediate] }, 7, now);
		expect(result.status).toBe('review');
		expect(result.path).toStrictEqual([
			{ expiresAt: now + 1, rsaBits: 2048, findings: [] },
			{ expiresAt: now, rsaBits: 2047, findings: ['expired', 'weakKey', 'unpinned'] }
		]);
	});

	it('never reports malformed expiry or key length as clean', () => {
		const malformed = { ...leaf, expiresAt: Number.NaN, rsaBits: 2048.5 };
		const result = reviewChain({ ...sample, certificates: [malformed] }, 7, now);
		expect(result.status).toBe('review');
		expect(result.path).toStrictEqual([
			{ expiresAt: null, rsaBits: 2048.5, findings: ['invalidExpiry', 'weakKey'] }
		]);
	});

	it.each([
		{ thisUpdate: now, nextUpdate: now + 1, findings: [] },
		{ thisUpdate: now - day - 1, nextUpdate: now + 1, findings: ['stale'] },
		{ thisUpdate: now - day, nextUpdate: now, findings: ['overdue'] },
		{ thisUpdate: now - day - 1, nextUpdate: now - 1, findings: ['overdue'] },
		{ thisUpdate: now + 1, nextUpdate: now + 2, findings: ['future'] }
	])('checks the CRL window [$thisUpdate, $nextUpdate)', ({ thisUpdate, nextUpdate, findings }) => {
		const result = reviewChain({ ...sample, leafCrl: { ...leafCrl, thisUpdate, nextUpdate } }, 7, now);
		expect(result.status).toBe(findings.length ? 'review' : 'clear');
		expect(result.crl).toStrictEqual({ window: { thisUpdate, nextUpdate }, findings });
	});

	it.each([now, now - 1, Number.NaN, Number.POSITIVE_INFINITY])(
		'withholds invalid windows ending at %s without hiding issuer pin failures',
		nextUpdate => {
			const crl = { ...leafCrl, issuerPinned: false, thisUpdate: now, nextUpdate };
			const result = reviewChain({ ...sample, leafCrl: crl }, 7, now);
			expect(result.status).toBe('review');
			expect(result.crl).toStrictEqual({ window: null, findings: ['issuerUnpinned', 'invalidWindow'] });
		}
	);

	it('denies foreign leaves, intermediates and CRLs before exposing any evidence', () => {
		const foreign = { ...leaf, tenant: 8, pinned: false, expiresAt: now - day };
		const attempts: SampleChain[] = [
			{ ...sample, certificates: [foreign] },
			{ ...sample, certificates: [leaf, foreign] },
			{ ...sample, leafCrl: { ...leafCrl, tenant: 8 } }
		];
		for (const attempt of attempts) {
			expect(reviewChain(attempt, 7, now)).toStrictEqual({ purpose: 'signing', status: 'denied' });
		}
	});

	it('rejects invalid tenant scope even if all identifiers coincide', () => {
		const unscoped: SampleChain = {
			...sample, certificates: [{ ...leaf, tenant: 0 }], leafCrl: { ...leafCrl, tenant: 0 }
		};
		expect(reviewChain(unscoped, 0, now)).toStrictEqual({ purpose: 'signing', status: 'denied' });
	});

	it('rejects a non-finite snapshot instead of silently skipping time checks', () => {
		expect(() => reviewChain(sample, 7, Number.NaN)).toThrow(RangeError);
	});

	it('shows both protocols and all three filter outcomes in the sample', () => {
		expect(preview.map(chain => [chain.purpose, chain.status])).toStrictEqual([
			['signing', 'review'], ['tlsServer', 'review'], ['tlsClient', 'denied'], ['encryption', 'clear']
		]);
		expect(preview[0].path?.map(cert => cert.findings)).toStrictEqual([['expired'], ['weakKey']]);
		expect(preview[1].path?.[0].findings).toStrictEqual(['unpinned']);
		expect(preview[1].crl?.findings).toStrictEqual(['issuerUnpinned', 'stale']);
	});
});

describe('certificate preview copy', () => {
	it.each(['en', 'zh', 'de'] as const)('supplies every label in %s', language => {
		const labels = copy[language];
		expect(Object.keys(labels).sort()).toStrictEqual(Object.keys(copy.en).sort());
		for (const label of Object.values(labels)) expect(label.trim()).not.toBe('');
	});

	it('addresses administrators formally', () => {
		expect(copy.zh.intro).toContain('您');
		expect(copy.de.intro).toMatch(/\bSie\b/);
	});
});
