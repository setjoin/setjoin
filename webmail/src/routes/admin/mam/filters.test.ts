import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import Devices from './devices/+page.svelte';
import Policies from './policies/+page.svelte';

vi.mock('$lib/admin/client', () => ({
	adminMAMListDevices: vi.fn(async () => ({ devices: [], total: 0 })),
	adminMAMListPolicies: vi.fn(async () => ({ global: [], groups: [] })),
}));

describe('device administration field names', () => {
	afterEach(() => { vi.clearAllMocks(); });

	it('keeps the device and compliance filters distinct after filtering', async () => {
		render(Devices);
		const platform = await screen.findByRole('combobox', { name: 'Platform' });
		const status = screen.getByRole('combobox', { name: 'Compliance status' });
		expect(platform).toHaveValue('');
		await fireEvent.change(status, { target: { value: 'non_compliant' } });
		expect(status).toHaveValue('non_compliant');
		expect(status).toHaveAccessibleName('Compliance status');
		expect(platform).toHaveValue('');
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
