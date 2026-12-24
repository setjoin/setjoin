import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores, mockSessionLoad } from '$lib/test-utils';
import { setLocale } from '$lib/i18n';
import { setDeviceAccess } from '../deviceTestSession';

vi.mock('$app/stores', async (original) => {
	const { writable } = await import('svelte/store');
	return {
		...await original<typeof import('$app/stores')>(),
		page: writable({ params: { id: '7' }, url: new URL('https://local.test/admin/mam/devices/7') }),
	};
});

const api = vi.hoisted(() => ({
	listDevices: vi.fn(),
	getEvents: vi.fn(),
	setPerDevicePolicy: vi.fn(),
	lockDevice: vi.fn(),
	unlockDevice: vi.fn(),
}));
vi.mock('$lib/admin/client', () => ({
	adminMAMGetDeviceEvents: api.getEvents,
	adminMAMSetPerDevicePolicy: api.setPerDevicePolicy,
	adminMAMListDevices: api.listDevices,
	adminMAMLockDevice: api.lockDevice,
	adminMAMUnlockDevice: api.unlockDevice,
}));

import Page from './+page.svelte';

const device = {
	id: 7,
	device_name: 'Field Tablet',
	platform: 'android',
	os_version: '14',
	app_version: '1.2.3',
	compliance_status: 'compliant',
	last_checkin_at: null,
	wipe_requested: false,
	user_id: 3,
	created_at: null,
};

describe('/admin/mam/devices/[id]', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		resetStores();
		mockSessionLoad();
		api.listDevices.mockResolvedValue({ devices: [device], total: 1 });
		api.getEvents.mockResolvedValue({
			events: [
				{
					device_id: 7,
					event_type: 'policy_applied',
					severity: 'info',
					details: { key: 'require_pin' },
					occurred_at: '2026-07-22T10:00:00Z',
				},
			],
			total: 1,
		});
	});

	afterEach(() => {
		resetStores();
		vi.unstubAllGlobals();
	});

	it('names the device event table as a keyboard-scrollable region with localized section headings', async () => {
		await renderAsUser(Page, {}, { isAdmin: true });
		setDeviceAccess();
		await waitFor(() => expect(screen.getByText('Field Tablet')).toBeInTheDocument());

		expect(screen.getByRole('heading', { level: 2, name: 'Policy overrides' })).toBeInTheDocument();

		const eventsRegion = screen.getAllByRole('region', { name: 'Device events' })
			.find((element) => element.getAttribute('tabindex') === '0');
		expect(eventsRegion).toBeDefined();
		expect(within(eventsRegion!).getByRole('columnheader', { name: 'Event' })).toBeInTheDocument();
		expect(within(eventsRegion!).getByText('policy_applied')).toBeInTheDocument();
	});

	it('localizes the region and actions names in zh', async () => {
		setLocale('zh');
		try {
			await renderAsUser(Page, {}, { isAdmin: true });
			setDeviceAccess();
			await waitFor(() => expect(screen.getByText('Field Tablet')).toBeInTheDocument());

			expect(screen.getByRole('heading', { level: 2, name: '策略覆盖' })).toBeInTheDocument();
			const eventsRegion = screen.getAllByRole('region', { name: '设备事件' })
				.find((element) => element.getAttribute('tabindex') === '0');
			expect(eventsRegion).toBeDefined();
			expect(within(eventsRegion!).getByRole('columnheader', { name: '事件' })).toBeInTheDocument();
		} finally {
			setLocale('en');
		}
	});
});
