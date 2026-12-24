import { afterEach, describe, expect, it, vi } from 'vitest';
import { tick } from 'svelte';
import { screen } from '@testing-library/svelte/svelte5';
import { get } from 'svelte/store';
import { renderAsUser, resetStores, mockSessionLoad } from '$lib/test-utils';
import { adminMAMListDevices, adminMAMLockDevice, adminMAMUnlockDevice } from '$lib/admin/client';
import { authInitializing } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { setDeviceAccess } from './deviceTestSession';
import Devices from './+page.svelte';

vi.mock('$lib/admin/client', () => ({
	adminMAMListDevices: vi.fn(async () => {
		const device = {
			id: 4,
			user_id: 13,
			device_name: 'Office tablet',
			platform: 'Android',
			os_version: '14',
			app_version: '2',
			compliance_status: 'non_compliant',
			last_checkin_at: null,
			wipe_requested: false,
			created_at: '2026-06-30T12:00:00Z',
		};
		return { devices: [device], total: 1 };
	}),
	adminMAMLockDevice: vi.fn(async () => ({ device_id: "4", status: "ok" })),
	adminMAMUnlockDevice: vi.fn(async () => ({ device_id: "4", status: "ok" })),
}));

function switchGuest(isGuest: boolean) {
	const session = get(jmapSession);
	if (!session) throw new Error('missing synthetic session');
	jmapSession.set({ ...session, isGuest });
}

async function mount(permissions = ['mam.read', 'mam.write']) {
	mockSessionLoad();
	await renderAsUser(Devices, {}, { isAdmin: true });
	setDeviceAccess(permissions);
	sessionResolved.set(true);
}

const identity = { name: 'View details for Office tablet (4)' };
const states = [
	['guest JMAP session', () => switchGuest(true)],
	['unresolved user', () => authInitializing.set(true)],
	['unresolved session', () => sessionResolved.set(false)],
	['write without read', () => setDeviceAccess(['mam.write'])]
] as const;

describe('device registry under changing authority', () => {
	afterEach(() => {
		resetStores();
		sessionResolved.set(false);
		vi.resetAllMocks();
		vi.unstubAllGlobals();
	});

	it.each(states)('retires visible device details on %s', async (_name, transition) => {
		await mount();
		expect(await screen.findByRole('link', identity)).toBeVisible();
		transition();
		await tick();
		expect(screen.queryByRole('link', identity)).toBeNull();
		expect(screen.queryByRole('button', { name: /Office tablet/ })).toBeNull();
		expect(adminMAMListDevices).toHaveBeenCalledTimes(1);
		expect(adminMAMLockDevice).not.toHaveBeenCalled();
		expect(adminMAMUnlockDevice).not.toHaveBeenCalled();
	});

	it('never begins a device read with only write permission', async () => {
		await mount(['mam.write']);
		await tick();
		expect(adminMAMListDevices).not.toHaveBeenCalled();
	});

	it('drops the pre-guest response across a same-turn scope replacement', async () => {
		const current = vi.mocked(adminMAMListDevices);
		type Response = Awaited<ReturnType<typeof adminMAMListDevices>>;
		let complete: (value: Response) => void = () => {};
		current.mockImplementationOnce(() => new Promise<Response>((resolve) => { complete = resolve; }));
		await mount();
		expect(current).toHaveBeenCalledTimes(1);
		switchGuest(true);
		switchGuest(false);
		expect(await screen.findByRole('link', identity)).toBeVisible();
		complete({ devices: [], total: 0 });
		await tick();
		expect(screen.getByRole('link', identity)).toBeVisible();
		expect(current).toHaveBeenCalledTimes(2);
	});
});
