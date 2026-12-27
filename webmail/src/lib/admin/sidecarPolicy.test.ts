import { describe, expect, it } from 'vitest';
import {
	defaultSidecarPolicy,
	validateSidecar,
	type ArtifactPin,
	type SidecarAdminEntry,
} from './sidecarPolicy';

const pin: ArtifactPin = {
	appId: 'pdfcraft',
	upstreamCommitSha: '0123456789abcdef0123456789abcdef01234567',
	sourceArchiveSha256: 'abcdef01'.repeat(8),
};
const approved: SidecarAdminEntry = {
	appId: 'pdfcraft',
	repoName: 'storytold/pdfcraft',
	tier: 'CoreOfficeEngine',
	serverEligible: true,
	license: 'MIT OR Apache-2.0',
	pin,
	forbiddenDependencies: false,
	qualification: 'Approved',
	enabled: false,
};

describe('defaultSidecarPolicy', () => {
	it('matches the 20 registered apps and their server eligibility in catalog order', () => {
		const { entries } = defaultSidecarPolicy();
		expect(entries).toHaveLength(20);
		expect(entries.filter((app) => app.tier === 'CoreOfficeEngine').map((app) => app.appId))
			.toEqual(['pdfcraft', 'wordcraft', 'gridcraft', 'deckcraft']);
		expect(entries.filter((app) => app.tier === 'ThirdPartySidecar').map((app) => app.appId))
			.toEqual([
				'photocraft', 'filmcraft', 'lightcraft', 'vectorcraft', 'effectcraft',
				'cadcraft', 'figcraft', 'designcraft', 'soundcraft', 'texturecraft',
				'anicraft', 'materialcraft', 'loopcraft', 'stencilcraft', 'fontcraft',
			]);
		expect(entries.filter((app) => app.tier === 'OperatorDesktopOnly').map((app) => app.appId))
			.toEqual(['boxcraft']);
		for (const app of entries) {
			expect(app.repoName).toBe(`storytold/${app.appId}`);
			expect(app.serverEligible).toBe(app.appId !== 'boxcraft');
			expect(app.license).toBe('MIT OR Apache-2.0');
		}
	});

	it('starts every app off with no evidence and never enables an app during assessment', () => {
		for (const entry of defaultSidecarPolicy().entries) {
			expect(entry).toMatchObject({
				enabled: false, pin: null, forbiddenDependencies: null, qualification: 'BlockedUnqualified',
			});
			expect(validateSidecar(entry)).toBe('BlockedUnqualified');
			const candidate = {
				...entry,
				pin: { ...pin, appId: entry.appId },
				forbiddenDependencies: false,
				qualification: 'Approved' as const,
			};
			expect(validateSidecar(candidate)).toBe(entry.serverEligible ? 'Approved' : 'BlockedUnqualified');
			expect(candidate.enabled).toBe(false);
		}
	});
});

describe('validateSidecar', () => {
	it.each([
		'', 'MIT', 'Apache-2.0', 'Apache-2.0 OR MIT', 'AGPL-3.0-only',
		'MIT OR Apache-2.0 ', 'mit or apache-2.0', 'MIT OR Apache-2.0 OR GPL-3.0-only',
	])('rejects the noncanonical app SPDX expression %j', (license) => {
		expect(validateSidecar({ ...approved, license })).toBe('BlockedLicense');
	});

	it('requires an independent pin for this app', () => {
		expect(validateSidecar({ ...approved, pin: null })).toBe('BlockedMissingPin');
		expect(validateSidecar({ ...approved, pin: { ...pin, appId: 'wordcraft' } }))
			.toBe('BlockedMissingPin');
	});

	it.each([
		['upstreamCommitSha', 40],
		['sourceArchiveSha256', 64],
	] as const)('requires exactly %s in lowercase hexadecimal', (field, length) => {
		for (const value of [
			'', 'a'.repeat(length - 1), 'a'.repeat(length + 1),
			'A'.repeat(length), 'g'.repeat(length), 'a'.repeat(length) + '\n',
		]) {
			expect(validateSidecar({ ...approved, pin: { ...pin, [field]: value } }))
				.toBe('BlockedMissingPin');
		}
	});

	it('rejects cloud or unlicensed dependency findings even with an approved verdict', () => {
		expect(validateSidecar({ ...approved, forbiddenDependencies: true })).toBe('BlockedCloudDep');
		expect(validateSidecar({ ...approved, forbiddenDependencies: null })).toBe('BlockedUnqualified');
	});

	it.each([
		'BlockedLicense', 'BlockedCloudDep', 'BlockedMissingPin', 'BlockedUnqualified',
	] as const)('preserves the server block %s even with valid pins', (qualification) => {
		expect(validateSidecar({ ...approved, qualification, enabled: true })).toBe(qualification);
	});

	it('refuses unknown verdicts, app substitutions and desktop promotion', () => {
		for (const change of [
			{ qualification: 'Pending' },
			{ repoName: 'other/pdfcraft' },
			{ tier: 'ThirdPartySidecar' },
			{ serverEligible: false },
			{ appId: 'tokencraft', repoName: 'storytold/tokencraft', pin: { ...pin, appId: 'tokencraft' } },
			{ appId: 'boxcraft', repoName: 'storytold/boxcraft', pin: { ...pin, appId: 'boxcraft' } },
		]) {
			expect(validateSidecar({ ...approved, ...change } as SidecarAdminEntry)).toBe('BlockedUnqualified');
		}
	});
});
