import { describe, expect, it } from 'vitest';
import { baselinePacks, validatePack } from './packs';

describe('validatePack', () => {
	it('accepts each baseline only for its own jurisdiction', () => {
		const { US, EU } = baselinePacks;
		expect(validatePack('US', US)).toEqual(US);
		expect(validatePack('EU', EU)).toEqual(EU);
		expect(validatePack('US', EU)).toBeNull();
		expect(validatePack('EU', US)).toBeNull();
	});

	it('returns an independent snapshot without modifying the input', () => {
		const input = Object.freeze({ ...baselinePacks.EU, revisionDate: '2024-02-29' });
		const result = validatePack('EU', input);
		expect(result).toEqual(input);
		expect(result).not.toBe(input);
	});

	it('rejects unreadable fields and revoked snapshots without throwing', () => {
		const unreadable = {
			...baselinePacks.US,
			get revisionDate(): never {
				throw new Error('Revision unavailable');
			}
		};
		expect(validatePack('US', unreadable)).toBeNull();

		const { proxy, revoke } = Proxy.revocable(baselinePacks.EU, {});
		revoke();
		expect(validatePack('EU', proxy)).toBeNull();
	});

	it.each([
		'0000-01-01', '2025-02-29', '2026-04-31', '2026-13-01', '2026-01-00',
		'2026-1-2', '2026-01-02T00:00:00Z', '', null, 20260102
	])('rejects invalid or non-calendar revision %s', (revisionDate) => {
		expect(validatePack('US', { ...baselinePacks.US, revisionDate })).toBeNull();
	});

	it('rejects incomplete, unknown and mixed tax or workflow definitions', () => {
		const { US, EU } = baselinePacks;
		for (const input of [
			undefined, null, [], 'US', {}, { jurisdiction: 'US', tax: US.tax, revisionDate: US.revisionDate },
			{ ...US, jurisdiction: 'us' }, { ...US, workflow: 1099 }, { ...US, tax: 'unknown' },
			{ ...US, tax: EU.tax }, { ...US, workflow: EU.workflow }
		]) {
			expect(validatePack('US', input)).toBeNull();
		}
		expect(validatePack('EU', { ...EU, tax: US.tax })).toBeNull();
		expect(validatePack('EU', { ...EU, workflow: US.workflow })).toBeNull();
	});

	it.each(['tenant_id', 'company_id', 'companyId', 'userId', 'role', 'enabled', 'html'])(
		'rejects extra metadata including %s',
		(field) => {
			expect(validatePack('EU', { ...baselinePacks.EU, [field]: 'unexpected' })).toBeNull();
		}
	);
});
