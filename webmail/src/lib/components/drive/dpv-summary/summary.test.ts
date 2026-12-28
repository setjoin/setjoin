import { describe, expect, it } from 'vitest';
import { versionProtection } from '$lib/drive/versionProtection';
import { summarizeProtection } from './summary';

const version = {
	id: 12,
	canSetDeleteProtection: false,
	deleteProtected: false,
	legalHoldActive: false,
	wormActive: false,
	effectiveDeleteProtected: false,
};

describe('version protection summary', () => {
	it.each([
		[false, false, false, false],
		[false, false, true, true],
		[false, true, false, true],
		[false, true, true, true],
		[true, false, false, true],
		[true, false, true, true],
		[true, true, false, true],
		[true, true, true, true],
	] as const)('tag=%s, Legal Hold=%s, WORM=%s, blocked=%s', (tag, hold, worm, blocked) => {
		const protection = versionProtection({
			...version,
			deleteProtected: tag,
			legalHoldActive: hold,
			wormActive: worm,
			effectiveDeleteProtected: blocked,
		});
		expect(summarizeProtection(protection)).toEqual({
			outcome: blocked ? 'blocked' : 'clear',
			rows: [
				{ source: 'tagged', state: tag ? 'active' : 'inactive' },
				{ source: 'held', state: hold ? 'active' : 'inactive' },
				{ source: 'locked', state: worm ? 'active' : 'inactive' },
			],
		});
	});

	it('never reports stale or incomplete flags as inactive', () => {
		for (const protection of [
			versionProtection(version, version, true),
			versionProtection({ id: version.id, canSetDeleteProtection: true }),
			versionProtection({ ...version, effectiveDeleteProtected: true }),
		]) {
			const summary = summarizeProtection(protection);
			expect(summary.outcome).toBe('unconfirmed');
			expect(summary.rows.map(row => row.state)).toEqual(['unknown', 'unknown', 'unknown']);
		}
	});
});
