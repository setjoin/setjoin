import { describe, expect, it } from 'vitest';
import {
	assessClassicAutodiscoverIsolation,
	type ClassicFreshProfile,
	type ClassicIsolationLab,
	type ClassicTarget
} from './classicAutodiscoverIsolation';

const sample = {
	sampleId: 'sample-2024-06-15',
	sampleSha256: 'ab'.repeat(32),
	stepsRef: 'open-read-save-draft',
	classicBuild: '16.0.17628.20144'
} as const;
const direct = { result: 'direct', identityRef: 'synthetic-42' } as const;

function target(id: string, serverBuild: string) {
	const serviceOrigin = `https://mail.${id}.test`;
	const authOrigin = `https://auth.${id}.test`;
	const discoveryPath = [`https://discover.${id}.test`, serviceOrigin];
	const profile = {
		...sample,
		profileId: `profile-${id}`,
		copyId: `copy-${id}`,
		fresh: true,
		client: 'windows-classic',
		account: 'provisioned-synthetic',
		accountType: 'exchange',
		autodiscover: {
			...direct, path: [...discoveryPath], prompt: 'sign-in', authOrigin, credentialsForwarded: false
		},
		mapiHttp: { ...direct, origin: serviceOrigin, read: true, write: true },
		nspi: { ...direct, origin: serviceOrigin },
		value: 'draft-saved'
	} as const satisfies ClassicFreshProfile;
	return { serviceOrigin, authOrigin, discoveryPath, serverBuild, profile } satisfies ClassicTarget;
}

function lab(id: string) {
	return {
		...sample,
		environmentRef: `lab-${id}`,
		isolatedSynthetic: true,
		authorizationRef: `approval-${id}`,
		reviewerRef: 'reviewer-1',
		windowsBuild: '22631.3737',
		role: 'owner',
		language: 'zh',
		region: 'CN',
		configurationRef: 'isolated-dns',
		identityRef: direct.identityRef,
		referenceExchange: target(`ref-${id}`, '15.2.1544.4'),
		candidate: target(`candidate-${id}`, 'candidate-1'),
		review: { receiptRef: `receipt-${id}`, difference: 'none', conclusion: 'accepted' }
	} as const satisfies ClassicIsolationLab;
}

const first = lab('a');
const second = lab('b');
const { candidate, referenceExchange, review } = first;
const { profile } = candidate;
const { autodiscover, mapiHttp, nspi } = profile;

function assess(changes: Partial<ClassicFreshProfile>, overrides: Partial<ClassicIsolationLab> = {}) {
	return assessClassicAutodiscoverIsolation({
		first: { ...first, candidate: { ...candidate, profile: { ...profile, ...changes } }, ...overrides },
		second
	});
}

describe('A09 Windows Outlook Classic fresh profile isolation', () => {
	it('requires both labs and leaves missing originals and authorization pending', () => {
		expect(assessClassicAutodiscoverIsolation().status).toBe('pending');
		expect(assessClassicAutodiscoverIsolation({ first }).status).toBe('pending');
		for (const field of ['authorizationRef', 'reviewerRef', 'windowsBuild', 'classicBuild',
			'role', 'language', 'region', 'configurationRef', 'sampleId', 'sampleSha256', 'stepsRef'] as const) {
			expect(assess({}, { [field]: '' }).status).toBe('pending');
		}
		expect(assess({}, { referenceExchange: { ...referenceExchange, profile: undefined } }).status)
			.toBe('pending');
		expect(assess({}, { isolatedSynthetic: false }).status).toBe('stop');
	});

	it('freezes the local checklist and keeps all live and legacy claims pending', () => {
		const report = assessClassicAutodiscoverIsolation({ first, second });
		expect(report).toMatchObject({
			scope: 'synthetic-only', enabled: false, status: 'consistent', independent: 'consistent',
			windowsLab: 'pending', comparison: 'pending', existingProfile: 'pending', redownloadedCache: 'pending'
		});
		for (const result of [report.first, report.second]) {
			expect(Object.isFrozen(result)).toBe(true);
			for (const side of [result.referenceExchange, result.candidate]) {
				expect(Object.isFrozen(side)).toBe(true);
				expect(side).toMatchObject({
					autodiscover: 'consistent', auth: 'consistent', mapiHttp: 'consistent',
					nspi: 'consistent', read: 'consistent', write: 'consistent'
				});
			}
		}
		expect(Object.isFrozen(report)).toBe(true);
		expect(Object.isFrozen(report.pending)).toBe(true);
		expect(report.first.receiptRef).toBe('receipt-a');
		expect(report.pending).toContain('windows-device');
	});

	it('rejects shared environments, targets, profiles and input copies across all four runs', () => {
		expect(assess({}, { environmentRef: second.environmentRef }).independent).toBe('stop');
		expect(assess({}, { candidate: { ...candidate, serviceOrigin: referenceExchange.serviceOrigin } })
			.first.scope).toBe('stop');
		expect(assess({ profileId: referenceExchange.profile.profileId }).status).toBe('stop');
		expect(assess({ copyId: second.referenceExchange.profile.copyId }).status).toBe('stop');
	});

	it('binds both fresh profiles to the approved Classic build, sample and steps', () => {
		for (const change of [
			{ fresh: false }, { client: 'other' }, { classicBuild: '16.0.1' },
			{ sampleId: 'other' }, { sampleSha256: 'cd'.repeat(32) }, { stepsRef: 'other' }
		] as const) {
			expect(assess(change).first.candidate.profile).toBe('stop');
		}
	});

	it('keeps blank profile evidence pending and compares nonblank strings exactly', () => {
		const blank = { stepsRef: ' \t ' } as const;
		expect(assess(blank, blank).first.candidate.profile).toBe('pending');
		expect(assess(blank).first.candidate.profile).toBe('pending');
		expect(assess({}, blank).first.candidate.profile).toBe('pending');
		expect(assess({ stepsRef: ` ${sample.stepsRef}` }).first.candidate.profile).toBe('stop');
	});

	it('requires a provisioned Exchange account and direct evidence for each protocol', () => {
		expect(assess({ account: 'mock' }).status).toBe('stop');
		for (const accountType of ['imap', 'ews-only', 'other'] as const) {
			expect(assess({ accountType }).status).toBe('stop');
		}
		for (const protocol of ['autodiscover', 'mapiHttp', 'nspi'] as const) {
			const missing = assess({ [protocol]: undefined });
			expect(missing.first.candidate[protocol]).toBe('pending');
			expect(missing.status).toBe('pending');
			for (const result of ['failed', 'proxy', 'origin-fallback', 'simulated'] as const) {
				const report = assess({ [protocol]: { ...profile[protocol], result } });
				expect(report.first.candidate[protocol]).toBe('stop');
				expect(report.status).toBe('stop');
			}
			const mismatch = assess({ [protocol]: { ...profile[protocol], identityRef: 'someone-else' } });
			expect(mismatch.status).toBe('stop');
		}
	});

	it('stops on a reference failure even with review pending and an intact candidate', () => {
		const ref = referenceExchange.profile;
		const report = assess({}, {
			referenceExchange: {
				...referenceExchange, profile: { ...ref, nspi: { ...ref.nspi, result: 'failed' } }
			},
			review: undefined
		});
		expect(report.first.referenceExchange.nspi).toBe('stop');
		expect(report.first.candidate.status).toBe('consistent');
		expect(report.status).toBe('stop');
	});

	it('requires direct mailbox read and write and binds both native services to the target', () => {
		for (const operation of ['read', 'write'] as const) {
			expect(assess({ mapiHttp: { ...mapiHttp, [operation]: false } }).status).toBe('stop');
			expect(assess({ mapiHttp: { ...mapiHttp, [operation]: undefined } }).status).toBe('pending');
		}
		const origin = referenceExchange.serviceOrigin;
		expect(assess({ mapiHttp: { ...mapiHttp, origin } }).status).toBe('stop');
		expect(assess({ nspi: { ...nspi, origin } }).status).toBe('stop');
	});

	it('checks every redirect, including loops and malformed approved origins', () => {
		for (const origin of ['http://mail.test', 'https://user@mail.test', 'https://mail.test/?key=hidden',
			'https://mail.test#fragment', candidate.serviceOrigin]) {
			const path = [origin, candidate.serviceOrigin];
			const report = assess({}, { candidate: {
				...candidate, discoveryPath: path, profile: { ...profile, autodiscover: { ...autodiscover, path } }
			} });
			expect(report.first.scope).toBe('stop');
			expect(JSON.stringify(report)).not.toContain(origin);
		}
		const path = ['https://discover.candidate-a.test.other.test', candidate.serviceOrigin];
		expect(assess({ autodiscover: { ...autodiscover, path } }).first.candidate.autodiscover).toBe('stop');
	});

	it('rejects off-target sign-in, forwarded credentials and unexpected or looping prompts', () => {
		expect(assess({}, { candidate: { ...candidate, authOrigin: referenceExchange.serviceOrigin } })
			.first.scope).toBe('stop');
		for (const change of [
			{ authOrigin: referenceExchange.authOrigin }, { credentialsForwarded: true },
			{ prompt: 'unexpected' }, { prompt: 'loop' }
		] as const) {
			expect(assess({ autodiscover: { ...autodiscover, ...change } }).first.candidate.auth).toBe('stop');
		}
	});

	it('requires a redacted review and a decision for intentional differences without waiving failures', () => {
		const different = { value: 'different-result' };
		expect(assess({}, { review: undefined }).status).toBe('pending');
		expect(assess({}, { review: { ...review, conclusion: 'pending' } }).status).toBe('pending');
		expect(assess({}, { review: { ...review, conclusion: 'rejected' } }).status).toBe('stop');
		expect(assess({}, { review: { ...review, difference: 'unexplained' } }).status).toBe('stop');
		expect(assess(different).status).toBe('stop');
		expect(assess({ autodiscover: { ...autodiscover, prompt: 'silent' } }).status).toBe('stop');
		const intentional = { ...review, difference: 'intentional' } as const;
		expect(assess(different, { review: intentional }).status).toBe('pending');
		const approved = { ...intentional, approvedDecisionRef: 'decision-1' };
		expect(assess(different, { review: approved }).status).toBe('consistent');
		expect(assess({ nspi: { ...nspi, result: 'proxy' } }, { review: approved }).status).toBe('stop');
		const unsafe = assess({}, { review: { ...review, receiptRef: 'user@example.test' } });
		expect(unsafe.status).toBe('pending');
		expect(unsafe.first.receiptRef).toBeNull();
	});
});
