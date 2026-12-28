import { describe, expect, it } from 'vitest';
import { versionProtection, type ProtectionVersion } from './versionProtection';

const clear = {
	id: 20, canSetDeleteProtection: true, deleteProtected: false,
	legalHoldActive: false, wormActive: false, effectiveDeleteProtected: false,
} satisfies ProtectionVersion;

describe('Drive version protection', () => {
	it.each([
		[false, false, false, false],
		[false, false, true, true],
		[false, true, false, true],
		[false, true, true, true],
		[true, false, false, true],
		[true, false, true, true],
		[true, true, false, true],
		[true, true, true, true],
	] as const)('tag %s, hold %s, WORM %s → blocked %s', (tagged, held, locked, blocked) => {
		const version = {
			...clear, deleteProtected: tagged, legalHoldActive: held, wormActive: locked,
			effectiveDeleteProtected: blocked,
		};
		expect(versionProtection(version)).toEqual({
			tagged, held, locked, confirmed: true, blocked, canToggle: true,
		});
		expect(versionProtection({ ...version, canSetDeleteProtection: false })).toEqual({
			tagged, held, locked, confirmed: true, blocked, canToggle: false,
		});
		expect(versionProtection({ ...version, effectiveDeleteProtected: !blocked })).toEqual({
			tagged, held, locked, confirmed: false, blocked: true, canToggle: false,
		});
	});

	it.each([
		'deleteProtected', 'legalHoldActive', 'wormActive', 'effectiveDeleteProtected', 'canSetDeleteProtection',
	] as const)('requires a boolean %s from the version list', field => {
		for (const value of [undefined, null, 0, 1, 'false', 'true']) {
			expect(versionProtection({ ...clear, [field]: value })).toMatchObject({
				confirmed: false, blocked: true, canToggle: false,
			});
		}
	});

	it.each([0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1])('rejects unsafe version ID %s', id => {
		expect(versionProtection({ ...clear, id })).toMatchObject({
			confirmed: false, blocked: true, canToggle: false,
		});
	});
});
