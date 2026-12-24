import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { setLocale } from '$lib/i18n';
import { jmapSession } from '$lib/stores/session';

const api = vi.hoisted(() => ({
	listDevices: vi.fn(),
	lockDevice: vi.fn(),
	unlockDevice: vi.fn(),
}));
vi.mock('$lib/admin/client', () => ({
	adminMAMListDevices: api.listDevices,
	adminMAMLockDevice: api.lockDevice,
	adminMAMUnlockDevice: api.unlockDevice,
}));

import Page from './+page.svelte';

const devices = [
	{
		id: 11,
		device_name: 'Alice Laptop',
		platform: 'macos',
		os_version: '14.5',
		app_version: '1.2.3',
		compliance_status: 'compliant',
		last_checkin_at: null,
		wipe_requested: false,
		user_id: 1,
		created_at: null,
	},
	{
		id: 12,
		device_name: '',
		platform: 'ios',
		os_version: '17.0',
		app_version: '1.2.3',
		compliance_status: 'grace',
		last_checkin_at: null,
		wipe_requested: true,
		user_id: 2,
		created_at: null,
	},
];

describe('/admin/mam/devices', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		resetStores();
		api.listDevices.mockResolvedValue({ devices, total: devices.length });
		api.lockDevice.mockResolvedValue({});
		api.unlockDevice.mockResolvedValue({});
	});

	it('exposes a named scroll region with distinct localized selection and action columns', async () => {
		await renderAsUser(Page, {}, { isAdmin: true });
		await waitFor(() => expect(screen.getByText('Alice Laptop')).toBeInTheDocument());

		const region = screen.getByRole('region', { name: 'MAM Devices' });
		expect(region).toHaveAttribute('tabindex', '0');
		expect(within(region).getByRole('columnheader', { name: 'Actions' })).toBeInTheDocument();

		const selectAll = within(region).getByRole('checkbox', { name: 'Select all rows on this page' });
		const first = within(region).getByRole('checkbox', { name: 'Select row Alice Laptop' });
		const second = within(region).getByRole('checkbox', { name: 'Select row #12' });

		await fireEvent.click(selectAll);
		expect(selectAll).toBeChecked();
		expect(first).toBeChecked();
		expect(second).toBeChecked();
		expect(screen.getByText('2 selected')).toBeInTheDocument();

		await fireEvent.click(first);
		expect(first).not.toBeChecked();
		expect(second).toBeChecked();
		expect(screen.getByText('1 selected')).toBeInTheDocument();
	});

	it('localizes the region, select-all, row selection, and actions names in zh', async () => {
		setLocale('zh');
		try {
			await renderAsUser(Page, {}, { isAdmin: true });
			await waitFor(() => expect(screen.getByText('Alice Laptop')).toBeInTheDocument());

			const region = screen.getByRole('region', { name: 'MAM 设备' });
			expect(within(region).getByRole('columnheader', { name: '操作' })).toBeInTheDocument();
			expect(within(region).getByRole('checkbox', { name: '选择当前页全部行' })).toBeInTheDocument();
			expect(within(region).getByRole('checkbox', { name: '选择行 Alice Laptop' })).toBeInTheDocument();
		} finally {
			setLocale('en');
		}
	});

	it('localizes the region, select-all, row selection, and actions names in de', async () => {
		setLocale('de');
		try {
			await renderAsUser(Page, {}, { isAdmin: true });
			await waitFor(() => expect(screen.getByText('Alice Laptop')).toBeInTheDocument());

			const region = screen.getByRole('region', { name: 'MAM-Geräte' });
			expect(within(region).getByRole('columnheader', { name: 'Aktionen' })).toBeInTheDocument();
			expect(within(region).getByRole('checkbox', { name: 'Alle Zeilen auf dieser Seite auswählen' })).toBeInTheDocument();
			expect(within(region).getByRole('checkbox', { name: 'Zeile Alice Laptop auswählen' })).toBeInTheDocument();
		} finally {
			setLocale('en');
		}
	});

	it('scopes select-all and bulk actions to the filtered devices', async () => {
		await renderAsUser(Page, {}, { isAdmin: true });
		await waitFor(() => expect(screen.getByText('Alice Laptop')).toBeInTheDocument());

		jmapSession.update(($session) => ({
			...$session!,
			capabilities: {
				...($session?.capabilities ?? {}),
				'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions: ['mam.write'] } },
			},
		}));

		await fireEvent.change(screen.getByLabelText('Platform'), { target: { value: 'macos' } });
		expect(screen.queryByText('#12')).toBeNull();
		const region = screen.getByRole('region', { name: 'MAM Devices' });
		const selectAll = within(region).getByRole('checkbox', { name: 'Select all rows on this page' });
		const first = within(region).getByRole('checkbox', { name: 'Select row Alice Laptop' });
		expect(within(region).queryByRole('checkbox', { name: 'Select row #12' })).toBeNull();

		await fireEvent.click(selectAll);
		expect(selectAll).toBeChecked();
		expect(first).toBeChecked();
		expect(screen.getByText('1 selected')).toBeInTheDocument();

		const lockAll = screen.getByRole('button', { name: 'Lock all' });
		await waitFor(() => expect(lockAll).not.toBeDisabled());
		await fireEvent.click(lockAll);
		await waitFor(() => expect(api.lockDevice).toHaveBeenCalledTimes(1));
		expect(api.lockDevice).toHaveBeenCalledWith(11);
		expect(api.lockDevice).not.toHaveBeenCalledWith(12);
		expect(api.listDevices).toHaveBeenCalledTimes(2);
	});
});
