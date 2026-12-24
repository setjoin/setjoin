import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { get } from 'svelte/store';
import { riskRemediation } from '$lib/stores/riskRemediation';
import { touRemediation } from '$lib/stores/touRemediation';
import {
	adminMAMGetDeviceEvents, adminMAMListDevices, adminMAMListPolicies, adminMAMLockDevice,
	adminMAMSetGlobalPolicy, adminMAMSetGroupPolicy, adminMAMSetPerDevicePolicy,
	adminMAMUnlockDevice, adminMAMUnsetGroupPolicy, adminMAMUnsetPerDevicePolicy,
	adminOfflineApproveDevice, adminOfflineDenyDevice, adminOfflineRevokeDevice,
	adminOfflineWipeDevice,
} from '../client';
import { adminFetch } from '../transport';

vi.mock('../transport', () => ({ adminFetch: vi.fn() }));

const send = vi.mocked(adminFetch);
const stillCurrent = () => true;
const disabledPolicy = { camera: 'disabled' };
const policyBody = JSON.stringify({ policies: disabledPolicy });
const groupBody = JSON.stringify({
	group_type: 'department', group_id: 7, policies: disabledPolicy,
});

type Guard = () => boolean;
type MAMCase = [name: string, path: string, options: Record<string, unknown>, call: (guard: Guard) => Promise<unknown>];

const mamCases: Array<MAMCase> = [
	['device list', '/admin/mam/devices', {}, (guard) => adminMAMListDevices(guard)],
	['lock', '/admin/mam/devices/41/lock', { method: 'POST' }, (guard) => adminMAMLockDevice(41, guard)],
	['unlock', '/admin/mam/devices/41/unlock', { method: 'POST' }, (guard) => adminMAMUnlockDevice(41, guard)],
	['device events', '/admin/mam/devices/41/events?limit=50', {}, (guard) => adminMAMGetDeviceEvents(41, 50, guard)],
	['per-device policy set', '/admin/mam/devices/41/policy', { method: 'PUT', body: policyBody }, (guard) => adminMAMSetPerDevicePolicy(41, disabledPolicy, guard)],
	['per-device policy unset', '/admin/mam/devices/41/policy/camera', { method: 'DELETE' }, (guard) => adminMAMUnsetPerDevicePolicy(41, 'camera', guard)],
	['policy list', '/admin/mam/policies', {}, (guard) => adminMAMListPolicies(guard)],
	['global policy set', '/admin/mam/policies', { method: 'PUT', body: policyBody }, (guard) => adminMAMSetGlobalPolicy(disabledPolicy, guard)],
	['group policy set', '/admin/mam/policies/group', { method: 'PUT', body: groupBody }, (guard) => adminMAMSetGroupPolicy('department', 7, disabledPolicy, guard)],
	['group policy unset', '/admin/mam/policies/group/department/7/camera', { method: 'DELETE' }, (guard) => adminMAMUnsetGroupPolicy('department', 7, 'camera', guard)],
];

describe('admin action lifetime transport', () => {
	beforeEach(() => {
		vi.resetAllMocks();
		touRemediation.set({ pending: false });
		riskRemediation.set({ pending: false });
	});
	afterEach(() => {
		vi.unstubAllGlobals();
		touRemediation.set({ pending: false });
		riskRemediation.set({ pending: false });
	});

	it('suppresses late 403 remediation after retirement', async () => {
		let settle!: (response: Response) => void;
		let dispatched!: () => void;
		const response = new Promise<Response>((resolve) => { settle = resolve; });
		const fetched = new Promise<void>((resolve) => { dispatched = resolve; });
		const fetchMock = vi.fn(() => { dispatched(); return response; });
		vi.stubGlobal('fetch', fetchMock);
		let current = true;
		// Use the real admin transport and exercise the complete read path.
		const real = await vi.importActual<typeof import('../transport')>('../transport');
		send.mockImplementationOnce(real.adminFetch);
		const request = adminMAMListDevices(() => current);
		await fetched;
		current = false;
		settle(Response.json({ remediation: 'terms', remediation_tou_id: 1 }, { status: 403 }));
		await expect(request).rejects.toMatchObject({ name: 'AbortError' });
		expect(fetchMock).toHaveBeenCalledTimes(1);
		expect(get(touRemediation).pending).toBe(false);
		expect(get(riskRemediation).pending).toBe(false);
	});

	it('retains the current actor’s terms prompt for an active lock request', async () => {
		const real = await vi.importActual<typeof import('../transport')>('../transport');
		send.mockImplementationOnce(real.adminFetch);
		vi.stubGlobal('fetch', vi.fn().mockResolvedValue(
			Response.json({ remediation: 'terms', remediation_tou_id: 9 }, { status: 403 }),
		));
		await expect(adminMAMLockDevice(41, stillCurrent)).rejects.toMatchObject({ status: 403 });
		expect(get(touRemediation)).toEqual({ pending: true, touId: 9 });
	});

	it.each(mamCases)('MAM %s forwards stillCurrent', async (_name, path, options, call) => {
		const refusal = new Error('synthetic transport refusal');
		send.mockRejectedValueOnce(refusal);
		await expect(call(stillCurrent)).rejects.toBe(refusal);
		expect(send).toHaveBeenCalledExactlyOnceWith(path, { ...options, stillCurrent });
	});

	it.each([
		['approve', adminOfflineApproveDevice, 200, { status: 'ok' }],
		['deny', adminOfflineDenyDevice, 200, { status: 'ok' }],
		['revoke', adminOfflineRevokeDevice, 200, { status: 'ok' }],
		['wipe', adminOfflineWipeDevice, 202, { status: 'wipe_requested', device_id: 57 }],
	] as const)('offline %s forwards stillCurrent', async (action, call, status, body) => {
		send.mockResolvedValueOnce(Response.json(body, { status }));
		await expect(call(57, stillCurrent)).resolves.toBeUndefined();
		expect(send).toHaveBeenCalledExactlyOnceWith(
			`/admin/offline/devices/57/${action}`,
			{ method: 'POST', stillCurrent },
		);
	});
});
