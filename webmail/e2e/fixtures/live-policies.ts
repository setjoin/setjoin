import { expect, type APIRequestContext } from '@playwright/test';
import type { AdminSwitch } from '../../src/lib/admin/switches';
import { psql } from '../helpers';

const endpoint = '/api/admin/switches';
const keys = ['feature.user_risk', 'feature.conditional_access'] as const;
type Policy = (typeof keys)[number];

export function requireDisposableStack(baseURL: string, workers: number): void {
	const origin = new URL(baseURL);
	if (workers !== 1 || !['localhost', '127.0.0.1', '[::1]'].includes(origin.hostname)
		|| !['http:', 'https:'].includes(origin.protocol) || origin.username || origin.password) {
		throw new Error('Live policy tests require one worker and a loopback gateway');
	}
	const marker = psql("SELECT shobj_description(oid, 'pg_database') FROM pg_database WHERE datname=current_database()");
	if (marker !== 'setjoin-disposable-test-db') {
		throw new Error('Live policy tests require a marked disposable database');
	}
}

async function policies(api: APIRequestContext): Promise<AdminSwitch[]> {
	const response = await api.get(endpoint, { maxRedirects: 0 });
	if (response.status() !== 200) throw new Error(`Read policy switches failed (${response.status()})`);
	return response.json();
}

async function change(api: APIRequestContext, key: Policy, enabled: boolean): Promise<void> {
	const response = await api.put(`${endpoint}/${key}`, {
		headers: { 'X-Audit-Reason': `Isolated browser policy suite ${enabled ? 'setup' : 'restore'}` },
		maxRedirects: 0,
		data: { enabled },
	});
	if (response.status() !== 204) throw new Error(`Update ${key} failed (${response.status()})`);
}

export async function withLivePolicies(api: APIRequestContext, includeRisk: boolean, use: () => Promise<void>): Promise<void> {
	const initial = await policies(api);
	for (const key of [...keys, 'feature.device_lockdown']) {
		const row = initial.find(setting => setting.key === key);
		if (!row || row.defaultEnabled !== false || row.storedEnabled !== false || row.gatewayEffective !== false) {
			throw new Error(`Expected fresh policy defaults for ${key}`);
		}
	}

	const attempted: Policy[] = [];
	const problems: unknown[] = [];
	try {
		for (const key of keys) {
			if (!includeRisk && key === 'feature.user_risk') continue;
			// A failed response may follow a committed write.
			attempted.push(key);
			await change(api, key, true);
		}
		await waitForPolicyState(api, attempted, true);
		await use();
	} catch (error) {
		problems.push(error);
	} finally {
		for (const key of attempted.reverse()) {
			try {
				await change(api, key, false);
			} catch (error) {
				problems.push(error);
			}
		}
		try {
			await waitForPolicyState(api, attempted, false);
		} catch (error) {
			problems.push(error);
		}
	}
	if (problems.length === 1) throw problems[0];
	if (problems.length > 1) throw new AggregateError(problems, 'Live policy setup, test or cleanup failed');
}

async function waitForPolicyState(api: APIRequestContext, expected: readonly Policy[], enabled: boolean) {
	await expect.poll(async () => {
		const list = await policies(api);
		return expected.every(key => list.some(row =>
			row.key === key && row.storedEnabled === enabled && row.gatewayEffective === enabled));
	}, { timeout: 10_000 }).toBe(true);
}
