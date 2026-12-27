import { describe, expect, it } from 'vitest';
import {
	buildPlatformDeployMatrix, PLATFORM_PROFILES,
	type PlatformComparison, type PlatformDeployment, type PlatformEvidence,
	type PlatformPrerequisites, type PlatformTarget
} from './platformDeployMatrix';

const target: PlatformTarget = {
	profileId: 'windows-narrator', deviceId: 'fixture-01', application: 'spreadsheet',
	osVersion: '11 23H2', browserVersion: null, screenReaderVersion: '10.0.22631',
	referenceBuild: 'ref-41', candidateBuild: 'candidate-12', role: 'editor',
	language: 'zh-CN', region: 'CN', configuration: 'lab-2024-06-15', zoomPercent: 200,
	inputMethod: 'Pinyin', font: 'Noto Sans CJK', license: 'lab-seat',
	cache: 'encrypted', offlineMode: 'edit', sampleId: 'sheet-01', sampleSha256: 'a'.repeat(64)
};

const prerequisites: PlatformPrerequisites = {
	environmentAvailable: true, comparisonApproved: true, originalAvailable: true,
	installable: true, workloadEnabled: true, userEntitled: true, licenseValid: true, offlineAllowed: true
};

function match(steps: string, value: string): PlatformComparison {
	return { steps, reference: value, observed: value, conclusion: 'match' };
}

const evidence = {
	target, referenceCopyId: 'copy-a', candidateCopyId: 'copy-b',
	checks: {
		deployment: match('Start the application', 'ready'),
		inputMethod: match('Compose the cell text', '合计'),
		font: match('Inspect the glyphs', 'complete'),
		language: match('Read the menu', '文件'),
		zoom: match('Set zoom to 200%', 'whole label visible'),
		keyboard: match('Press Tab', 'B1 focused'),
		screenReader: match('Focus A1', 'A1 合计'),
		offline: match('Disconnect and edit A1', 'queued'),
		returnToOriginal: match('Reopen in original tool', 'A1 preserved'),
		server: match('Reconnect', 'change accepted once'),
		secondDevice: match('Refresh on second device', 'same value'),
		peripheral: match('Inspect braille output', 'A1'),
		license: match('Check lab entitlement', 'valid')
	},
	offline: {
		canRead: true, canEdit: true, canQueue: true, requiresCurrentGrant: true, rechecksBeforeReplay: true
	},
	afterRevocation: {
		canRead: false, canEdit: false, canQueue: false, canReplay: false, cacheCleared: true
	}
} satisfies PlatformEvidence;

function assess(overrides: Partial<PlatformDeployment> = {}) {
	return buildPlatformDeployMatrix([{ target, prerequisites, evidence, ...overrides }])[0];
}

describe('platform deployment comparisons', () => {
	it('lists planned environments independently and leaves every untested target unverified', () => {
		const rows = buildPlatformDeployMatrix(PLATFORM_PROFILES.map(profile => ({
			target: { ...target, profileId: profile.id, browserVersion: profile.browser ? '122' : null },
			prerequisites
		})));
		expect(new Set(rows.map(row => row.profile?.environment))).toEqual(
			new Set(['web', 'windows', 'mac', 'mobile', 'virtual-desktop', 'isolated'])
		);
		expect(rows.map(row => row.profile?.screenReader)).toEqual(
			expect.arrayContaining(['NVDA', 'JAWS', 'Narrator', 'VoiceOver', 'TalkBack'])
		);
		for (const row of rows) {
			expect(row).toMatchObject({
				evidenceStatus: 'missing', syntheticStatus: 'unverified', liveStatus: 'unverified'
			});
		}
	});

	it('retains exact comparison details without extending a synthetic result to live use', () => {
		const row = assess();
		expect(row).toMatchObject({
			profile: { os: 'Windows', client: 'desktop', browser: null, screenReader: 'Narrator' },
			copies: { reference: 'copy-a', candidate: 'copy-b' },
			localStatus: 'passed', syntheticStatus: 'passed', liveStatus: 'unverified'
		});
		expect(row.local.find(check => check.key === 'inputMethod')?.comparison).toEqual(evidence.checks.inputMethod);
	});

	it('rejects unknown profiles, placeholder versions and incomplete or incompatible targets', () => {
		for (const change of [
			{ profileId: 'future-device' }, { osVersion: 'unknown' }, { screenReaderVersion: ' ' },
			{ browserVersion: '122' }, { profileId: 'web-edge-nvda' }, { zoomPercent: NaN },
			{ sampleSha256: 'short' }, { license: '' }
		]) {
			const incomplete = { ...target, ...change };
			const row = assess({ target: incomplete, evidence: { ...evidence, target: incomplete } });
			expect(row.evidenceStatus).toBe('rejected');
			expect(row.syntheticStatus).toBe('unverified');
		}
	});

	it('never reuses evidence across devices, builds, settings, samples or assistive technology', () => {
		const web = { ...target, profileId: 'web-edge-nvda', browserVersion: '122' };
		const rows = buildPlatformDeployMatrix([
			{ target: web, prerequisites, evidence: { ...evidence, target: web } },
			...[{ deviceId: 'fixture-02' }, { profileId: 'web-firefox-nvda' }, { browserVersion: '123' },
				{ candidateBuild: 'candidate-13' }, { referenceBuild: 'ref-42' }, { screenReaderVersion: '12' },
				{ configuration: 'another-lab' }, { role: 'reader' }, { sampleSha256: 'b'.repeat(64) }
			].map(change => ({ target: { ...web, ...change }, prerequisites, evidence: { ...evidence, target: web } }))
		]);
		expect(rows[0].syntheticStatus).toBe('passed');
		for (const row of rows.slice(1)) {
			expect(row).toMatchObject({ evidenceStatus: 'rejected', copies: null, syntheticStatus: 'unverified' });
			expect(row.local.every(check => check.comparison === null)).toBe(true);
		}
		expect(assess({ evidence: { ...evidence, candidateCopyId: 'copy-a' } }).syntheticStatus).toBe('unverified');
	});

	it('reports simultaneous installation, workload, user, license and policy blocks separately', () => {
		const row = assess({ prerequisites: {
			...prerequisites, installable: false, workloadEnabled: false, userEntitled: false,
			licenseValid: false, offlineAllowed: false
		} });
		expect(row.syntheticStatus).toBe('blocked');
		expect(row.blockedBy).toEqual([
			'app-not-installable', 'workload-disabled', 'user-denied', 'license-invalid', 'offline-denied'
		]);
	});

	it('keeps missing labs, comparison authority, originals and unknown grants pending', () => {
		const row = assess({ prerequisites: {
			...prerequisites, environmentAvailable: false, comparisonApproved: false,
			originalAvailable: false, licenseValid: null, userEntitled: null
		} });
		expect(row.syntheticStatus).toBe('unverified');
		expect(row.blockedBy).toEqual([]);
		expect(row.pending).toEqual([
			'environmentAvailable', 'comparisonApproved', 'originalAvailable', 'userEntitled', 'licenseValid'
		]);
	});

	it('does not turn local coverage into proof of the whole chain', () => {
		const checks: Partial<typeof evidence.checks> = { ...evidence.checks };
		for (const key of ['server', 'secondDevice', 'peripheral', 'license'] as const) delete checks[key];
		const row = assess({ evidence: { ...evidence, checks } });
		expect(row.localStatus).toBe('passed');
		expect(row.external.map(check => check.result)).toEqual(Array(4).fill('unverified'));
		expect(row.syntheticStatus).toBe('unverified');
	});

	it('requires complete steps, explicit review and a decision for each intentional difference', () => {
		function review(screenReader: PlatformComparison) {
			return assess({ evidence: { ...evidence, checks: { ...evidence.checks, screenReader } } });
		}
		const changed = { ...evidence.checks.screenReader, observed: '合计 A1' };
		expect(review(changed).syntheticStatus).toBe('failed');
		const intentional = {
			...changed, difference: 'label before address', conclusion: 'intentional-difference'
		} as const;
		expect(review(intentional).syntheticStatus).toBe('failed');
		const approved = { ...intentional, approvedDecisionId: 'decision-17' };
		expect(review(approved).syntheticStatus).toBe('passed');
		expect(review({ ...approved, steps: '' }).syntheticStatus).toBe('unverified');
		expect(review({ ...approved, conclusion: 'failed' }).syntheticStatus).toBe('failed');
	});

	it('returns frozen snapshots without freezing or retaining the caller’s mutable observations', () => {
		const input = { ...target };
		const keyboard = { ...evidence.checks.keyboard };
		const rows = buildPlatformDeployMatrix([{
			target: input, prerequisites, evidence: { ...evidence, checks: { ...evidence.checks, keyboard } }
		}]);
		input.deviceId = 'changed';
		keyboard.observed = 'changed';
		const row = rows[0];
		const recorded = row.local.find(check => check.key === 'keyboard')?.comparison;
		expect(row.target.deviceId).toBe('fixture-01');
		expect(recorded?.observed).toBe('B1 focused');
		for (const item of [PLATFORM_PROFILES, rows, row, row.profile, row.target, row.prerequisites,
			row.local, recorded, row.external, row.blockedBy, row.offline.observation, row.revocation.observation]) {
			expect(Object.isFrozen(item)).toBe(true);
		}
	});
});

describe('offline and revocation invariants', () => {
	it('requires encrypted storage, current rights and a fresh check before replay', () => {
		for (const change of [{ requiresCurrentGrant: false }, { rechecksBeforeReplay: false }, { canRead: false }]) {
			const row = assess({ evidence: { ...evidence, offline: { ...evidence.offline, ...change } } });
			expect(row.offline.result).toBe('failed');
			expect(row.syntheticStatus).toBe('failed');
		}
		const session = { ...target, cache: 'session' } as const;
		expect(assess({ target: session, evidence: { ...evidence, target: session } }).offline.result).toBe('failed');
	});

	it('distinguishes an online-only result from read-only access and rejects queued read-only edits', () => {
		for (const mode of ['none', 'read'] as const) {
			const limited = { ...target, offlineMode: mode };
			const offline = { ...evidence.offline, canRead: mode === 'read', canEdit: false, canQueue: false };
			const deployment = {
				target: limited, prerequisites: { ...prerequisites, offlineAllowed: mode === 'read' },
				evidence: { ...evidence, target: limited, offline,
					checks: { ...evidence.checks, offline: match('Disconnect', mode) } }
			};
			expect(assess(deployment).syntheticStatus).toBe('passed');
			expect(assess({ ...deployment, evidence: {
				...deployment.evidence, offline: { ...offline, canQueue: true }
			} }).syntheticStatus).toBe('failed');
		}
	});

	it('keeps revocation pending without proof and rejects residual access or uncleared caches', () => {
		const partial: PlatformEvidence = {
			target, referenceCopyId: 'copy-a', candidateCopyId: 'copy-b', checks: evidence.checks
		};
		expect(assess({ evidence: partial }).offline.result).toBe('unverified');
		expect(assess({ evidence: { ...partial, offline: evidence.offline } })).toMatchObject({
			localStatus: 'passed', revocation: { result: 'unverified' }, syntheticStatus: 'unverified'
		});
		for (const change of [
			{ canRead: true }, { canEdit: true }, { canQueue: true }, { canReplay: true }, { cacheCleared: false }
		]) {
			const afterRevocation = { ...evidence.afterRevocation, ...change };
			const row = assess({ evidence: { ...evidence, afterRevocation } });
			expect(row.revocation.result).toBe('failed');
			expect(row.syntheticStatus).toBe('failed');
		}
	});
});
