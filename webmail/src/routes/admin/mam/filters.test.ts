import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores, mockSessionLoad } from '$lib/test-utils';
import Devices from './devices/+page.svelte';
import Policies from './policies/+page.svelte';
import { setDeviceAccess } from './devices/deviceTestSession';

vi.mock('$lib/admin/client', () => ({
	adminMAMListDevices: vi.fn(async () => {
		const defaults = {
			user_id: 13, os_version: '14', app_version: '2', last_checkin_at: null,
			wipe_requested: false, created_at: '2026-06-30T12:00:00Z',
		};
		const devices = [
			{ ...defaults, id: 4, platform: 'Android', device_name: 'Office tablet', compliance_status: 'non_compliant' },
			{ ...defaults, id: 5, platform: 'Android', device_name: 'Meeting tablet', compliance_status: 'compliant' },
			{ ...defaults, id: 6, platform: 'iOS', device_name: 'Lab phone', compliance_status: 'non_compliant' },
		];
		return { devices, total: devices.length };
	}),
	adminMAMListPolicies: vi.fn(async () => ({ global: [], groups: [] })),
}));

describe('device administration field names', () => {
	afterEach(() => { vi.clearAllMocks(); resetStores(); vi.unstubAllGlobals(); });

	it('keeps the device and compliance filters distinct after filtering', async () => {
		mockSessionLoad();
		await renderAsUser(Devices, {}, { isAdmin: true });
		setDeviceAccess(['mam.read']);
		const platform = await screen.findByRole('combobox', { name: 'Platform' });
		const status = screen.getByRole('combobox', { name: 'Compliance status' });
		expect(platform).toHaveValue('');
		expect(await screen.findByRole('link', { name: 'View details for Lab phone (6)' })).toBeVisible();
		await fireEvent.change(platform, { target: { value: 'Android' } });
		expect(platform).toHaveAccessibleName('Platform');
		expect(platform).toHaveValue('Android');
		expect(status).toHaveValue('');
		expect(screen.queryByRole('link', { name: 'View details for Lab phone (6)' })).toBeNull();
		expect(screen.getByRole('link', { name: 'View details for Meeting tablet (5)' })).toBeVisible();
		await fireEvent.change(status, { target: { value: 'non_compliant' } });
		expect(status).toHaveValue('non_compliant');
		expect(status).toHaveAccessibleName('Compliance status');
		expect(platform).toHaveValue('Android');
		expect(platform).toHaveAccessibleName('Platform');
		expect(screen.getByRole('link', { name: 'View details for Office tablet (4)' })).toBeVisible();
		expect(screen.queryByRole('link', { name: 'View details for Meeting tablet (5)' })).toBeNull();
		await fireEvent.change(platform, { target: { value: '' } });
		expect(platform).toHaveValue('');
		expect(status).toHaveValue('non_compliant');
		expect(screen.getByRole('link', { name: 'View details for Lab phone (6)' })).toBeVisible();
	});

	it('identifies the target type independently of its selected group', async () => {
		mockSessionLoad();
		await renderAsUser(Policies, {}, { isAdmin: true });
		setDeviceAccess();
		const type = await screen.findByRole('combobox', { name: 'Policy target type' });
		expect(type).toHaveValue('department');
		await fireEvent.change(type, { target: { value: 'role' } });
		expect(type).toHaveValue('role');
		expect(type).toHaveAccessibleName('Policy target type');
	});
});
