import type { APIRequestContext } from '@playwright/test';
import { describe, expect, it, vi } from 'vitest';
import { requireDisposableStack, withLivePolicies } from '../../e2e/fixtures/live-policies';

const risk = 'feature.user_risk';
const access = 'feature.conditional_access';

function stack(dropAccessAck = false) {
	const flags = new Map<string, boolean>([risk, access, 'feature.device_lockdown'].map(key => [key, false] as const));
	const get = vi.fn(async () => ({
		status: () => 200,
		json: async () => Array.from(flags, ([key, state]) => ({
			key, defaultEnabled: false, storedEnabled: state, gatewayEffective: state
		}))
	}));
	const put = vi.fn(async (path: string, options: { data: { enabled: boolean }, headers: Record<string, string> }) => {
		const key = path.slice('/api/admin/switches/'.length);
		expect(options.headers['X-Audit-Reason']).toBeTruthy();
		expect(flags.has(key)).toBe(true);
		flags.set(key, options.data.enabled);
		if (key === access && options.data.enabled && dropAccessAck) throw new Error('lost response');
		return { status: () => 204 };
	});
	return { api: { get, put } as unknown as APIRequestContext, flags, put };
}

describe('isolated browser policy switches', () => {
	it('restores both switches when the live exercise fails', async () => {
		const { api, flags } = stack();
		await expect(withLivePolicies(api, true, async () => {
			expect(flags.get(access)).toBe(true);
			expect(flags.get(risk)).toBe(true);
			expect(flags.get('feature.device_lockdown')).toBe(false);
			throw new Error('exercise failed');
		})).rejects.toThrow('exercise failed');
		expect([...flags.values()]).toEqual([false, false, false]);
	});

	it('restores even a committed enable with a lost response', async () => {
		const { api, flags } = stack(true);
		const exercise = vi.fn();
		await expect(withLivePolicies(api, true, exercise)).rejects.toThrow('lost response');
		expect(exercise).not.toHaveBeenCalled();
		expect([...flags.values()]).toEqual([false, false, false]);
	});

	it('never enables user risk for the device-only run', async () => {
		const { api, flags, put } = stack();
		await withLivePolicies(api, false, async () => {
			expect(flags.get(access)).toBe(true);
			expect(flags.get(risk)).toBe(false);
		});
		expect(put).toHaveBeenCalledTimes(2);
		expect([...flags.values()]).toEqual([false, false, false]);
	});

	it('refuses drift, remote hosts and multiple workers before mutation', async () => {
		const { api, flags, put } = stack();
		flags.set(risk, true);
		await expect(withLivePolicies(api, true, vi.fn())).rejects.toThrow('fresh');
		expect(put).not.toHaveBeenCalled();
		expect(() => requireDisposableStack('https://gateway.invalid', 1)).toThrow('loopback');
		expect(() => requireDisposableStack('http://127.0.0.1', 2)).toThrow('one worker');
	});
});
