import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import Devices from './devices/+page.svelte';
import Policies from './policies/+page.svelte';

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
	afterEach(() => { vi.clearAllMocks(); });

	it('keeps the device and compliance filters distinct after filtering', async () => {
		render(Devices);
		const platform = await screen.findByRole('combobox', { name: 'Platform' });
		const status = screen.getByRole('combobox', { name: 'Compliance status' });
		expect(platform).toHaveValue('');
		expect(await screen.findByRole('link', { name: 'Lab phone' })).toBeVisible();
		await fireEvent.change(platform, { target: { value: 'Android' } });
		expect(platform).toHaveAccessibleName('Platform');
		expect(platform).toHaveValue('Android');
		expect(status).toHaveValue('');
		expect(screen.queryByRole('link', { name: 'Lab phone' })).toBeNull();
		expect(screen.getByRole('link', { name: 'Meeting tablet' })).toBeVisible();
		await fireEvent.change(status, { target: { value: 'non_compliant' } });
		expect(status).toHaveValue('non_compliant');
		expect(status).toHaveAccessibleName('Compliance status');
		expect(platform).toHaveValue('Android');
		expect(platform).toHaveAccessibleName('Platform');
		expect(screen.getByRole('link', { name: 'Office tablet' })).toBeVisible();
		expect(screen.queryByRole('link', { name: 'Meeting tablet' })).toBeNull();
		await fireEvent.change(platform, { target: { value: '' } });
		expect(platform).toHaveValue('');
		expect(status).toHaveValue('non_compliant');
		expect(screen.getByRole('link', { name: 'Lab phone' })).toBeVisible();
	});

	it('identifies the target type independently of its selected group', async () => {
		render(Policies);
		const type = await screen.findByRole('combobox', { name: 'Policy target type' });
		expect(type).toHaveValue('department');
		await fireEvent.change(type, { target: { value: 'role' } });
		expect(type).toHaveValue('role');
		expect(type).toHaveAccessibleName('Policy target type');
	});
});
