import { expect, it, vi } from 'vitest';
import { readNetworkCost } from './networkCost';

it('uses the active NetworkManager connection cost, failing closed when unknown', async () => {
	for (const [answer, expected] of [['u 1','metered'], ['u 2','unmetered'], ['u 3','metered'], ['u 0','unknown']]) {
		expect(await readNetworkCost('linux', vi.fn(async () => answer))).toBe(expected);
	}
	expect(await readNetworkCost('linux', async () => { throw new Error('no system bus'); })).toBe('unknown');
});
