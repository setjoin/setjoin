import { describe, expect, it } from 'vitest';
import { buildOmePurviewInterop, type OmePurviewInput, type SyntheticComparison } from './omePurviewInterop';

const prerequisites = {
	externalAdminApproved: true, syntheticOnly: true, isolatedEnvironment: true,
	outlookClassicAvailable: true, outlookClassicTestLicense: true,
	purviewMessageEncryptionTestLicense: true, purviewLabelsTestLicense: true,
	isolatedProtectionService: true, rightsManagementActive: true
} as const;
const scope = {
	environmentId: 'lab-1', approvalId: 'approval-1', reviewerId: 'review-1',
	outlookClassicBuild: '16.0.17328.20142', candidateBuild: 'fixture-42', serviceVersion: 'test-1',
	configurationId: 'policy-1', identityId: 'guest-1', role: 'external-recipient',
	language: 'zh-CN', region: 'CN', sampleId: 'fixture-2024-06-15'
} as const;
const referenceCopy = { copyId: 'ref', sha256: 'a1'.repeat(32), stepsId: 'steps-1' } as const;
const candidateCopy = { ...referenceCopy, copyId: 'candidate' } as const;
const blocked = {
	source: 'synthetic', reference: 'blocked', candidate: 'blocked', review: 'matched'
} as const;
const allowed = { ...blocked, reference: 'allowed', candidate: 'allowed' } as const;
const fixture = {
	prerequisites, scope, referenceCopy, candidateCopy,
	comparisons: {
		'sensitivity-label': { ...blocked, reference: 'expected-label', candidate: 'expected-label' },
		'external-recipient': allowed,
		forward: blocked,
		copy: blocked,
		'offline-before-expiry': allowed,
		'offline-at-expiry': { ...blocked, reference: 'expired', candidate: 'expired' },
		'after-revocation': { ...blocked, reference: 'revoked', candidate: 'revoked' }
	}
} as const satisfies OmePurviewInput;

function expectBlocked(input: OmePurviewInput, reason: string) {
	const { blockers, microsoft } = buildOmePurviewInterop(input);
	expect(blockers).toContain(reason);
	expect(microsoft.canExecute).toBe(false);
	expect(microsoft.returnToSource.every(row => row.synthetic === null)).toBe(true);
}

describe('OME and Purview synthetic acceptance', () => {
	it('defaults to the original system for every unverified operation', () => {
		const { microsoft, nativeSmime, blockers } = buildOmePurviewInterop();
		expect(blockers).toContain('externalAdminApproved');
		expect(nativeSmime).toBe('unverified');
		expect(microsoft).toMatchObject({
			enabled: false, status: 'unverified', canExecute: false, canDecrypt: false,
			supported: [], readOnly: []
		});
		expect(microsoft.returnToSource.map(row => row.check)).toEqual([
			'sensitivity-label', 'external-recipient', 'forward', 'copy',
			'offline-before-expiry', 'offline-at-expiry', 'after-revocation'
		]);
	});

	it.each(Object.keys(prerequisites))('requires explicit confirmation of %s', key => {
		expectBlocked({ ...fixture, prerequisites: { ...prerequisites, [key]: false } }, key);
	});

	it.each(Object.keys(scope))('requires a redacted, nonempty %s', key => {
		expectBlocked({ ...fixture, scope: { ...scope, [key]: ' ' } }, key);
	});

	it('requires the same synthetic input and steps on independent copies', () => {
		expectBlocked({ ...fixture, referenceCopy: undefined }, 'referenceCopy');
		expectBlocked({ ...fixture, candidateCopy: referenceCopy }, 'shared-copy');
		expectBlocked({ ...fixture, candidateCopy: { ...candidateCopy, sha256: 'x'.repeat(64) } }, 'candidateCopy');
		expectBlocked({ ...fixture, candidateCopy: { ...candidateCopy, sha256: 'b2'.repeat(32) } }, 'different-sample');
		expectBlocked({ ...fixture, candidateCopy: { ...candidateCopy, stepsId: 'steps-2' } }, 'different-steps');
	});

	it('cannot promote even complete matching fixtures or local S/MIME success to Microsoft evidence', () => {
		const report = buildOmePurviewInterop({ ...fixture, nativeSmime: 'local-success' });
		expect(report.blockers).toEqual([]);
		expect(report.nativeSmime).toBe('local-success');
		expect(report.microsoft).toMatchObject({
			status: 'unverified', enabled: false, canExecute: false, canDecrypt: false,
			supported: [], readOnly: [], pending: ['outlook-classic', 'licensed-protection-service', 'second-device']
		});
		for (const row of report.microsoft.returnToSource) {
			expect(row.liveComparison).toBe('pending');
			expect(row.synthetic?.conclusion).toBe('matched');
		}
		const local = buildOmePurviewInterop({ ...fixture, comparisons: {}, nativeSmime: 'local-success' });
		expect(local.microsoft.returnToSource.every(row => row.synthetic === null)).toBe(true);
	});

	it('preserves per-operation differences and requires an approved decision for intentional ones', () => {
		const difference = { ...blocked, candidate: 'allowed' } as const;
		const intentional = { ...difference, review: 'intentional-difference' } as const;
		const { microsoft } = buildOmePurviewInterop({
			...fixture,
			comparisons: {
				forward: difference,
				copy: { ...intentional, approvedDecisionId: ' ' },
				'after-revocation': { ...intentional, approvedDecisionId: 'decision-1' },
				'sensitivity-label': { ...fixture.comparisons['sensitivity-label'], candidate: 'wrong-label', review: 'rejected' }
			}
		});
		const review = (check: string) => microsoft.returnToSource.find(row => row.check === check)?.synthetic;
		expect(review('forward')).toEqual({
			reference: 'blocked', candidate: 'allowed', different: true, conclusion: 'unresolved', decisionId: null
		});
		expect(review('copy')?.conclusion).toBe('unresolved');
		expect(review('after-revocation')).toMatchObject({ conclusion: 'documented-difference', decisionId: 'decision-1' });
		expect(review('sensitivity-label')?.conclusion).toBe('rejected');
		expect(review('external-recipient')).toBeNull();
		expect(microsoft.status).toBe('unverified');
	});

	it('discards foreign sources, wrong result types and extra mail content', () => {
		const foreign = { ...allowed, source: 'native-smime', bodyText: 'private-content' };
		const report = buildOmePurviewInterop({
			...fixture, comparisons: { forward: foreign as SyntheticComparison, 'sensitivity-label': allowed }
		});
		expect(report.microsoft.returnToSource.every(row => row.synthetic === null)).toBe(true);
		expect(JSON.stringify(report)).not.toContain('private-content');
	});

	it('freezes detached snapshots without freezing caller data or carrying evidence between identities', () => {
		const mutableScope = { ...scope, identityId: 'guest-1' };
		const first = buildOmePurviewInterop({ ...fixture, scope: mutableScope });
		mutableScope.identityId = 'guest-2';
		const second = buildOmePurviewInterop({ ...fixture, scope: mutableScope, comparisons: {} });
		expect(first.scope).toEqual(scope);
		expect(second.scope.identityId).toBe('guest-2');
		expect(second.microsoft.returnToSource.every(row => row.synthetic === null)).toBe(true);
		const { microsoft } = first;
		for (const value of [first, first.scope, first.reference, first.candidate, first.prerequisites,
			first.blockers, microsoft, microsoft.pending, microsoft.supported, microsoft.readOnly,
			microsoft.returnToSource, ...microsoft.returnToSource, ...microsoft.returnToSource.map(row => row.synthetic)]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
	});
});
